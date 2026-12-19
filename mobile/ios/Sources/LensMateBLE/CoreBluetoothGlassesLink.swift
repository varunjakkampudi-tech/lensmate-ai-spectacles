import Foundation
import LensMateCore

#if canImport(CoreBluetooth)
import CoreBluetooth

// CoreBluetooth central structure for the GATT profile in
// docs/ble-gatt.md: scan (service-UUID filtered), connect, discover,
// subscribe, fragment writes with write-without-response flow control,
// reassemble notifications into protocol frames.
//
// Honest boundary: this has NOT been compiled in this repository's
// Linux CI (no Swift toolchain), has never run on an iPhone, and has
// never talked to glasses. The protocol v2 session handshake (hello /
// pairing / mutual signed-ephemeral auth / sealed session_ready) is
// implemented by LensMateSessionAuthenticator in LensMateSecurity and
// injected here; pair()/reconnect() fail closed without one: a bonded
// BLE link alone never reports "paired", and no capture/media/speech
// may flow before the authenticator returns (protocol/README.md).
// Inbound-frame ownership: the authenticator consumes inboundFrames
// during the handshake; afterwards the app must create exactly one
// iterator for sealed session frames (AsyncStream is single-consumer:
// concurrent iterators would split frames). Buffered frames yielded
// during the handoff are retained by the stream.

public final class CoreBluetoothGlassesLink: NSObject, GlassesLink,
    CBCentralManagerDelegate, CBPeripheralDelegate, @unchecked Sendable
{
    private let queue = DispatchQueue(label: "tech.lensmate.ble")
    private let authenticator: (any GlassesSessionAuthenticating)?
    private let identifierStore: any PeripheralIdentifierStoring
    private var central: CBCentralManager!

    // All mutable state below is touched only on `queue`, except the
    // AsyncStream continuation which is safe to yield from any queue.
    private var deviceState = DeviceState()
    private var discovered: [UUID: CBPeripheral] = [:]
    private var scanResults: [UUID: DiscoveredGlasses] = [:]
    private var scanContinuation: CheckedContinuation<[DiscoveredGlasses], Error>?
    private var connectContinuation: CheckedContinuation<Void, Error>?
    private var peripheral: CBPeripheral?
    private var phoneToGlasses: CBCharacteristic?
    private var glassesToPhone: CBCharacteristic?
    private var subscribed = false
    private var nextFrameID: UInt16 = 0
    private var writeQueue: [Data] = []
    private var reassemblers: [BLEChannel: BLEReassembler] = [
        .control: BLEReassembler(channel: .control),
        .bulk: BLEReassembler(channel: .bulk),
    ]
    private var inboundContinuation: AsyncStream<Data>.Continuation?
    private var inboundStream: AsyncStream<Data>!

    /// - Parameter restoreIdentifier: `BackgroundBLE.restoreIdentifier`
    ///   in production, together with the bluetooth-central background
    ///   mode. Nil means foreground only (tests/previews).
    public init(
        authenticator: (any GlassesSessionAuthenticating)? = nil,
        identifierStore: any PeripheralIdentifierStoring =
            InMemoryPeripheralIdentifierStore(),
        restoreIdentifier: String? = nil
    ) {
        self.authenticator = authenticator
        self.identifierStore = identifierStore
        super.init()
        makeInboundStream()
        var options: [String: Any] = [:]
        if let restoreIdentifier {
            options[CBCentralManagerOptionRestoreIdentifierKey] = restoreIdentifier
        }
        central = CBCentralManager(delegate: self, queue: queue, options: options)
    }

    private func makeInboundStream() {
        inboundStream = AsyncStream { continuation in
            inboundContinuation = continuation
        }
    }

    /// Stream of reassembled inbound protocol frames (unvalidated wire
    /// data until the protocol layer accepts them). Ends on disconnect;
    /// re-read this property after reconnecting for the new stream.
    public var inboundFrames: AsyncStream<Data> { inboundStream }

    public var state: DeviceState {
        get async { queue.sync { deviceState } }
    }

    // MARK: - Scan

    public func scan(timeout: TimeInterval) async throws -> [DiscoveredGlasses] {
        // Scan is always filtered by the LensMate Link service UUID:
        // required for background scanning, and the advertisement
        // carries nothing else to match on (docs/ble-gatt.md privacy).
        // Advertised name is deliberately not used for identity.
        try await withCheckedThrowingContinuation { continuation in
            queue.async {
                guard self.central.state == .poweredOn else {
                    continuation.resume(throwing: GlassesLinkError.bluetoothUnavailable)
                    return
                }
                guard self.scanContinuation == nil else {
                    continuation.resume(
                        throwing: GlassesLinkError.protocolViolation("scan already running"))
                    return
                }
                self.discovered = [:]
                self.scanResults = [:]
                self.scanContinuation = continuation
                self.central.scanForPeripherals(
                    withServices: [CBUUID(string: LensMateGATT.serviceUUIDString)],
                    options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
                self.queue.asyncAfter(deadline: .now() + timeout) {
                    self.finishScan()
                }
            }
        }
    }

    private func finishScan() {
        guard let continuation = scanContinuation else { return }
        scanContinuation = nil
        central.stopScan()
        continuation.resume(returning: Array(scanResults.values))
    }

    // MARK: - Pair / reconnect / disconnect / forget

    public func pair(
        _ device: DiscoveredGlasses,
        ownerDecision: @escaping @Sendable (PairingConfirmationPrompt) async
            -> PairingOwnerDecision
    ) async throws -> DeviceState {
        guard let authenticator else {
            // Fail closed: without the protocol session layer there is
            // no honest way to report "paired".
            throw GlassesLinkError.sessionLayerUnavailable
        }
        let target: CBPeripheral? = queue.sync {
            UUID(uuidString: device.id).flatMap { discovered[$0] }
        }
        guard let target else { throw GlassesLinkError.notPaired }
        queue.sync { deviceState = deviceTransition(deviceState, .startPairing) }
        do {
            try await connectAndPrepare(target)
            // Accessing the encrypted characteristics triggers the iOS
            // system pairing prompt (Just Works LESC: the glasses have
            // no display/keyboard). Bonding alone authorizes nothing;
            // the authenticator's owner confirmation + mutual auth do.
            let deviceID = try await authenticator.runHandshake(
                link: self, isFirstPairing: true, ownerDecision: ownerDecision)
            // No silent replacement: pairing different glasses over an
            // existing record refuses here. The owner must forget the
            // old glasses first, then pair again.
            guard identifierStore.save(
                identifier: target.identifier.uuidString,
                identityFingerprint: deviceID,
                replacingExisting: false)
            else {
                throw GlassesLinkError.protocolViolation(
                    "different glasses already paired; forget them first")
            }
            return queue.sync {
                deviceState = deviceTransition(
                    deviceState, .pairSuccess(deviceID: deviceID, batteryPercent: nil))
                return deviceState
            }
        } catch {
            await disconnect()
            queue.sync {
                deviceState = deviceTransition(
                    deviceState, .pairFailure(message: "Pairing failed."))
            }
            throw error
        }
    }

    public func reconnect() async throws -> DeviceState {
        guard let authenticator else {
            throw GlassesLinkError.sessionLayerUnavailable
        }
        guard let stored = identifierStore.loadRecord(),
              let uuid = UUID(uuidString: stored.identifier)
        else { throw GlassesLinkError.notPaired }
        // Direct retrieval first; a service-UUID scan is the fallback
        // the app drives via scan()/pair() when this throws notPaired
        // (bond deleted, new phone, identifier stale).
        let known = central.retrievePeripherals(withIdentifiers: [uuid])
        guard let target = known.first else { throw GlassesLinkError.notPaired }
        do {
            try await connectAndPrepare(target)
            // Bonded is not authenticated: fresh sessionId, fresh
            // ephemerals, mutual auth on every reconnection.
            let deviceID = try await authenticator.runHandshake(
                link: self, isFirstPairing: false,
                // Never confirm (or repeat) on reconnect.
                ownerDecision: { _ in .codesMismatch })
            // The reconnected glasses must be the stored glasses. A
            // fingerprint mismatch fails closed and never rewrites
            // the stored record to the new device.
            if let expected = stored.identityFingerprint,
               expected != deviceID {
                throw GlassesLinkError.fingerprintMismatch
            }
            return queue.sync {
                if deviceState.link == .disconnected {
                    deviceState = deviceTransition(deviceState, .reconnect)
                    deviceState.deviceID = deviceID
                } else {
                    deviceState = deviceTransition(deviceState, .startPairing)
                    deviceState = deviceTransition(
                        deviceState,
                        .pairSuccess(deviceID: deviceID, batteryPercent: nil))
                }
                return deviceState
            }
        } catch {
            await disconnect()
            throw error
        }
    }

    public func disconnect() async {
        let target: CBPeripheral? = queue.sync { peripheral }
        if let target {
            central.cancelPeripheralConnection(target)
        }
        queue.sync { teardownLinkState() }
    }

    public func forget() async throws {
        await disconnect()
        identifierStore.clear()
        queue.sync { deviceState = deviceTransition(deviceState, .forget) }
        // Delete protocol pairing material (peer identity + local
        // identity seed). Local state above is already forgotten if
        // this throws, and the error still surfaces: silently keeping
        // pairing keys after "forget" would be a false claim.
        try await authenticator?.forgetPairing()
        // iOS gives apps no API to delete the system BLE bond. The app
        // must tell the owner to also forget the device in iOS
        // Settings; until then a stale bond grants nothing, because
        // protocol pairing is what authorizes (docs/ble-gatt.md).
        // TODO(bench): verify forget + re-pair UX on device.
    }

    private func teardownLinkState() {
        // Disconnect stops capture and speech (state machine), ends
        // the inbound stream (unblocking any handshake wait), and
        // discards session keys: a restored/reconnected link is
        // never an authenticated session.
        authenticator?.invalidateSession()
        if deviceState.link == .paired {
            deviceState = deviceTransition(deviceState, .disconnect())
        }
        peripheral = nil
        phoneToGlasses = nil
        glassesToPhone = nil
        subscribed = false
        writeQueue = []
        reassemblers = [
            .control: BLEReassembler(channel: .control),
            .bulk: BLEReassembler(channel: .bulk),
        ]
        inboundContinuation?.finish()
        makeInboundStream()
    }

    // MARK: - Connect + GATT discovery

    private func connectAndPrepare(_ target: CBPeripheral) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                guard self.central.state == .poweredOn else {
                    continuation.resume(throwing: GlassesLinkError.bluetoothUnavailable)
                    return
                }
                guard self.connectContinuation == nil else {
                    continuation.resume(
                        throwing: GlassesLinkError.protocolViolation("connect in progress"))
                    return
                }
                self.peripheral = target
                target.delegate = self
                self.connectContinuation = continuation
                self.central.connect(target, options: nil)
                // Bounded connect: never hang the pairing flow.
                // TODO(bench): tune from measured reconnect latency.
                self.queue.asyncAfter(deadline: .now() + 15) {
                    if let pending = self.connectContinuation {
                        self.connectContinuation = nil
                        self.central.cancelPeripheralConnection(target)
                        pending.resume(throwing: GlassesLinkError.timeout)
                    }
                }
            }
        }
    }

    private func finishConnect(_ result: Result<Void, Error>) {
        guard let continuation = connectContinuation else { return }
        connectContinuation = nil
        continuation.resume(with: result)
    }

    // MARK: - Send

    public func send(frame: Data) async throws {
        try await send(frame: frame, channel: .control)
    }

    public func send(frame: Data, channel: BLEChannel) async throws {
        // Frames arrive encoded (session traffic already sealed). The
        // caller schedules control ahead of bulk; this queue preserves
        // enqueue order and fragments one frame at a time.
        // TODO(bench): priority queue so a control frame enqueued
        // mid-bulk-frame interleaves between bulk fragments; the
        // fragment format already permits it (docs/ble-gatt.md).
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                guard let peripheral = self.peripheral,
                      self.phoneToGlasses != nil, self.subscribed
                else {
                    continuation.resume(throwing: GlassesLinkError.disconnected)
                    return
                }
                // maximumWriteValueLength is ATT_MTU - 3 for this link.
                let attMTU = peripheral.maximumWriteValueLength(for: .withoutResponse) + 3
                do {
                    let fragmenter = try BLEFragmenter(
                        channel: channel, frameID: self.nextFrameID,
                        frameLength: frame.count, attMTU: attMTU)
                    self.nextFrameID &+= 1
                    for index in 0..<fragmenter.fragmentCount {
                        if let attValue = fragmenter.fragment(index: index, of: frame) {
                            self.writeQueue.append(attValue)
                        }
                    }
                    self.pumpWrites()
                    continuation.resume()
                } catch {
                    continuation.resume(
                        throwing: GlassesLinkError.protocolViolation("\(error)"))
                }
            }
        }
    }

    /// Write-without-response flow control: never overrun the stack.
    /// A fragment that cannot be queued must fail the send/session,
    /// never drop silently (receiver would see a gap).
    private func pumpWrites() {
        guard let peripheral, let characteristic = phoneToGlasses else { return }
        while !writeQueue.isEmpty, peripheral.canSendWriteWithoutResponse {
            let attValue = writeQueue.removeFirst()
            peripheral.writeValue(attValue, for: characteristic, type: .withoutResponse)
        }
    }

    // MARK: - CBCentralManagerDelegate

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        if central.state != .poweredOn {
            finishScan()
            finishConnect(.failure(GlassesLinkError.bluetoothUnavailable))
            teardownLinkState()
        }
    }

    public func centralManager(
        _ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any], rssi RSSI: NSNumber
    ) {
        discovered[peripheral.identifier] = peripheral
        // Name is not identity and is not advertised by design; RSSI is
        // only a proximity hint for the pairing picker.
        scanResults[peripheral.identifier] = DiscoveredGlasses(
            id: peripheral.identifier.uuidString, advertisedName: nil,
            rssi: RSSI.intValue)
    }

    public func centralManager(
        _ central: CBCentralManager, didConnect peripheral: CBPeripheral
    ) {
        peripheral.discoverServices([CBUUID(string: LensMateGATT.serviceUUIDString)])
    }

    public func centralManager(
        _ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        finishConnect(.failure(GlassesLinkError.disconnected))
    }

    public func centralManager(
        _ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        finishConnect(.failure(GlassesLinkError.disconnected))
        teardownLinkState()
    }

    public func centralManager(
        _ central: CBCentralManager, willRestoreState dict: [String: Any]
    ) {
        // State restoration (restore identifier + bluetooth-central
        // background mode, BackgroundBLE.swift): adopt only the exact
        // stored paired peripheral, and only as an unauthenticated
        // handle. Nothing is paired, captured, or spoken until
        // reconnect() re-runs discovery + mutual authentication +
        // fingerprint check. Any other restored peripheral is
        // cancelled, never silently substituted.
        // TODO(bench): verify restoration/relaunch behaviour and
        // reconnect latency on a physical iPhone before claiming
        // background reconnect works.
        let restored = dict[CBCentralManagerRestoredStatePeripheralsKey]
            as? [CBPeripheral] ?? []
        for candidate in restored {
            guard BackgroundBLE.mayAdoptRestoredPeripheral(
                restoredIdentifier: candidate.identifier.uuidString,
                stored: identifierStore.loadRecord())
            else {
                central.cancelPeripheralConnection(candidate)
                continue
            }
            peripheral = candidate
            candidate.delegate = self
        }
    }

    // MARK: - CBPeripheralDelegate

    public func peripheral(
        _ peripheral: CBPeripheral, didDiscoverServices error: Error?
    ) {
        guard error == nil,
              let service = peripheral.services?.first(where: {
                  $0.uuid == CBUUID(string: LensMateGATT.serviceUUIDString)
              })
        else {
            finishConnect(.failure(GlassesLinkError.protocolViolation("service not found")))
            central.cancelPeripheralConnection(peripheral)
            return
        }
        peripheral.discoverCharacteristics(
            [
                CBUUID(string: LensMateGATT.phoneToGlassesUUIDString),
                CBUUID(string: LensMateGATT.glassesToPhoneUUIDString),
            ],
            for: service)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService, error: Error?
    ) {
        guard error == nil, let characteristics = service.characteristics else {
            finishConnect(
                .failure(GlassesLinkError.protocolViolation("characteristics not found")))
            central.cancelPeripheralConnection(peripheral)
            return
        }
        for characteristic in characteristics {
            switch characteristic.uuid {
            case CBUUID(string: LensMateGATT.phoneToGlassesUUIDString):
                phoneToGlasses = characteristic
            case CBUUID(string: LensMateGATT.glassesToPhoneUUIDString):
                glassesToPhone = characteristic
            default:
                break
            }
        }
        guard phoneToGlasses != nil, let notify = glassesToPhone else {
            finishConnect(
                .failure(GlassesLinkError.protocolViolation("characteristics missing")))
            central.cancelPeripheralConnection(peripheral)
            return
        }
        // Subscribing (and the first encrypted write) is what triggers
        // the iOS pairing prompt on first pairing.
        peripheral.setNotifyValue(true, for: notify)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid
            == CBUUID(string: LensMateGATT.glassesToPhoneUUIDString)
        else { return }
        if error != nil || !characteristic.isNotifying {
            finishConnect(.failure(GlassesLinkError.disconnected))
            central.cancelPeripheralConnection(peripheral)
            return
        }
        subscribed = true
        finishConnect(.success(()))
    }

    public func peripheral(
        _ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid
            == CBUUID(string: LensMateGATT.glassesToPhoneUUIDString),
            error == nil, let value = characteristic.value, !value.isEmpty
        else { return }
        // Route by fragment channel; reserved channels are a violation.
        let channelRaw = (value[value.startIndex] >> 4) & 0x03
        guard let channel = BLEChannel(rawValue: channelRaw),
              var reassembler = reassemblers[channel]
        else {
            central.cancelPeripheralConnection(peripheral)
            return
        }
        do {
            let status = try reassembler.feed(value)
            reassemblers[channel] = reassembler
            if case .complete(let frame) = status {
                inboundContinuation?.yield(frame)
            }
        } catch {
            // Fragment gap/violation on a reliable ordered link: fail
            // closed, end the session, never resynchronise.
            reassemblers[channel] = reassembler
            central.cancelPeripheralConnection(peripheral)
        }
    }

    public func peripheralIsReady(
        toSendWriteWithoutResponse peripheral: CBPeripheral
    ) {
        pumpWrites()
    }

    public func peripheral(
        _ peripheral: CBPeripheral, didModifyServices invalidatedServices: [CBService]
    ) {
        // GATT layout changed under us: rediscover from scratch rather
        // than trusting stale characteristic handles.
        phoneToGlasses = nil
        glassesToPhone = nil
        subscribed = false
        peripheral.discoverServices([CBUUID(string: LensMateGATT.serviceUUIDString)])
    }
}
#endif

