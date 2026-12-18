import XCTest
@testable import LensMateCore
import LensMateAudio
import LensMateBLE

/// Slice: capture into Ask, private speech gate, persistent
/// peripheral-ID store, background BLE policy. Pure logic only —
/// picker/camera, AVAudioSession routing, CoreBluetooth restoration,
/// and UserDefaults persistence across relaunch still need a Mac
/// build and physical-device proof. Nothing here claims otherwise.
final class AskCaptureSpeechStoreTests: XCTestCase {
    private func jpeg(_ bytes: [UInt8] = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9]) -> Data {
        Data(bytes)
    }

    private func paired(privateAudio: Bool = true) -> DeviceState {
        var device = deviceTransition(DeviceState(), .startPairing)
        device = deviceTransition(
            device, .pairSuccess(deviceID: "fingerprint-1", batteryPercent: 80))
        device = deviceTransition(device, .setPrivateAudio(privateAudio))
        return device
    }

    // MARK: AskCapture

    func testPhoneCaptureSourcesAreLabelledTruthfully() throws {
        let chosen = try AskCapture(jpegData: jpeg(), source: .phoneLibraryDeliberate)
        XCTAssertEqual(chosen.source.label, "Photo you chose on this phone")
        XCTAssertTrue(chosen.source.isPhoneCapture)
        let taken = try AskCapture(jpegData: jpeg(), source: .phoneCameraDeliberate)
        XCTAssertEqual(taken.source.label, "Photo you took on this phone")
    }

    func testCaptureRejectsEmptyNonJPEGTruncatedAndOversize() {
        XCTAssertThrowsError(try AskCapture(jpegData: Data(), source: .phoneLibraryDeliberate)) {
            XCTAssertEqual($0 as? AskCaptureError, .empty)
        }
        // PNG magic mislabelled as JPEG is refused.
        XCTAssertThrowsError(try AskCapture(
            jpegData: Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
            source: .phoneLibraryDeliberate)) {
            XCTAssertEqual($0 as? AskCaptureError, .notJPEG)
        }
        // Truncated JPEG without EOI is refused.
        XCTAssertThrowsError(try AskCapture(
            jpegData: Data([0xFF, 0xD8, 0xFF, 0xE0]),
            source: .phoneCameraDeliberate)) {
            XCTAssertEqual($0 as? AskCaptureError, .notJPEG)
        }
        var oversize = Data([0xFF, 0xD8, 0xFF])
        oversize.append(Data(count: AskCapture.maxJPEGBytes))
        oversize.append(Data([0xFF, 0xD9]))
        XCTAssertThrowsError(try AskCapture(jpegData: oversize, source: .phoneLibraryDeliberate)) {
            guard case .tooLarge = $0 as? AskCaptureError else {
                return XCTFail("expected tooLarge, got \($0)")
            }
        }
    }

    func testGlassesCaptureRequiresAuthenticatedDeliberateRequest() throws {
        XCTAssertThrowsError(try AskCapture.verifiedGlassesCapture(
            assembledJPEG: jpeg(), authenticatedSessionID: 0, requestID: 9)) {
            XCTAssertEqual($0 as? AskCaptureError, .unverifiedGlassesCapture)
        }
        XCTAssertThrowsError(try AskCapture.verifiedGlassesCapture(
            assembledJPEG: jpeg(), authenticatedSessionID: 7, requestID: 0)) {
            XCTAssertEqual($0 as? AskCaptureError, .unverifiedGlassesCapture)
        }
        let capture = try AskCapture.verifiedGlassesCapture(
            assembledJPEG: jpeg(), authenticatedSessionID: 7, requestID: 9)
        XCTAssertEqual(capture.source, .glassesVerified)
        XCTAssertFalse(capture.source.isPhoneCapture)
    }

    func testConsentBindingInvalidatesOnCaptureOrQuestionChange() throws {
        let capture = try AskCapture(jpegData: jpeg(), source: .phoneLibraryDeliberate)
        let binding = AskConsentBinding(capture: capture, question: "What does that sign say?")
        XCTAssertTrue(binding.matches(capture: capture, question: "What does that sign say?"))
        XCTAssertFalse(binding.matches(capture: capture, question: "Different question?"))
        XCTAssertFalse(binding.matches(capture: nil, question: "What does that sign say?"))
        let other = try AskCapture(
            jpegData: jpeg([0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10, 0xFF, 0xD9]),
            source: .phoneLibraryDeliberate)
        XCTAssertFalse(binding.matches(capture: other, question: "What does that sign say?"))
    }

    // MARK: Private route classification (never glasses, never speaker)

    func testRouteClassifierOnlyVerifiesPrivateAccessories() {
        func route(_ types: [String]) -> AudioRoute {
            PrivateRouteClassifier.classify(
                outputs: types.map { AudioOutputPort(portTypeRawValue: $0) })
        }
        XCTAssertEqual(route(["Headphones"]), .verifiedPrivateAccessory)
        XCTAssertEqual(route(["BluetoothA2DPOutput"]), .verifiedPrivateAccessory)
        XCTAssertEqual(route(["BluetoothLE"]), .verifiedPrivateAccessory)
        XCTAssertEqual(route(["Speaker"]), .phoneSpeaker)
        XCTAssertEqual(route(["Receiver"]), .receiver)
        // AirPlay could be a room speaker/TV; USB/car/line-out unknown.
        XCTAssertEqual(route(["AirPlay"]), .unknown)
        XCTAssertEqual(route(["USBAudio"]), .unknown)
        XCTAssertEqual(route(["CarAudio"]), .unknown)
        XCTAssertEqual(route([]), .unknown)
        // Mixed outputs during a transition fail closed.
        XCTAssertEqual(route(["Headphones", "Speaker"]), .phoneSpeaker)
        XCTAssertEqual(route(["Headphones", "AirPlay"]), .unknown)
    }

    func testSpeechGateStopsOnRouteLossDisconnectAndInterruption() {
        var gate = PrivateSpeechGate()
        // Speaker route never starts.
        XCTAssertEqual(
            gate.requestStart(answerText: "Answer", device: paired(), currentRoute: .phoneSpeaker),
            .textOnly(reason: "Audio route is not private. Showing the answer as text."))
        XCTAssertEqual(gate.state, .stoppedTextOnly)

        XCTAssertEqual(
            gate.requestStart(
                answerText: "Answer", device: paired(),
                currentRoute: .verifiedPrivateAccessory),
            .speak(route: .verifiedPrivateAccessory))
        XCTAssertEqual(gate.state, .speaking)
        // Route drops mid-sentence: stop, do not resume by itself.
        XCTAssertTrue(gate.reevaluate(device: paired(), currentRoute: .phoneSpeaker))
        XCTAssertEqual(gate.state, .stoppedTextOnly)
        XCTAssertFalse(gate.reevaluate(
            device: paired(), currentRoute: .verifiedPrivateAccessory))

        _ = gate.requestStart(
            answerText: "Answer", device: paired(),
            currentRoute: .verifiedPrivateAccessory)
        let disconnected = deviceTransition(paired(), .disconnect())
        XCTAssertTrue(gate.reevaluate(
            device: disconnected, currentRoute: .verifiedPrivateAccessory))

        _ = gate.requestStart(
            answerText: "Answer", device: paired(),
            currentRoute: .verifiedPrivateAccessory)
        XCTAssertTrue(gate.interruptionBegan())
        XCTAssertEqual(gate.state, .stoppedTextOnly)

        // Empty answer and disconnected private audio never speak.
        XCTAssertEqual(
            gate.requestStart(
                answerText: "  ", device: paired(),
                currentRoute: .verifiedPrivateAccessory),
            .textOnly(reason: "There is no answer to read aloud."))
        if case .speak = gate.requestStart(
            answerText: "Answer", device: paired(privateAudio: false),
            currentRoute: .verifiedPrivateAccessory) {
            XCTFail("Disconnected private audio must stay text-only")
        }
    }

    // MARK: Peripheral identifier store (no silent replacement)

    func testInMemoryStoreRefusesSilentReplacement() {
        let store = InMemoryPeripheralIdentifierStore()
        let first = UUID().uuidString
        let second = UUID().uuidString
        XCTAssertTrue(store.save(
            identifier: first, identityFingerprint: "fp-1", replacingExisting: false))
        // Different peripheral or fingerprint: refused, record intact.
        XCTAssertFalse(store.save(
            identifier: second, identityFingerprint: "fp-2", replacingExisting: false))
        XCTAssertFalse(store.save(
            identifier: first, identityFingerprint: "fp-2", replacingExisting: false))
        XCTAssertEqual(store.loadRecord()?.identifier, first)
        XCTAssertEqual(store.loadRecord()?.identityFingerprint, "fp-1")
        // Explicit replacement (owner-confirmed re-pair after forget).
        XCTAssertTrue(store.save(
            identifier: second, identityFingerprint: "fp-2", replacingExisting: true))
        XCTAssertEqual(store.load(), second)
        // Invalid identifier never stored; forget clears.
        XCTAssertFalse(store.save(
            identifier: "not-a-uuid", identityFingerprint: nil, replacingExisting: true))
        store.clear()
        XCTAssertNil(store.loadRecord())
    }

    func testUserDefaultsStorePersistsAndRefusesCorruptOverwrite() throws {
        let suite = "lensmate.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = UserDefaultsPeripheralIdentifierStore(defaults: defaults)
        let identifier = UUID().uuidString
        XCTAssertTrue(store.save(
            identifier: identifier, identityFingerprint: "fp-1",
            replacingExisting: false))
        // A fresh store over the same defaults sees the record
        // (relaunch persistence structure; device proof still owed).
        let relaunched = UserDefaultsPeripheralIdentifierStore(defaults: defaults)
        XCTAssertEqual(relaunched.loadRecord()?.identifier, identifier)
        XCTAssertEqual(relaunched.loadRecord()?.identityFingerprint, "fp-1")
        XCTAssertFalse(relaunched.hasCorruptRecord)

        defaults.set(Data("corrupt".utf8),
                     forKey: UserDefaultsPeripheralIdentifierStore.defaultsKey)
        XCTAssertNil(store.loadRecord())
        XCTAssertTrue(store.hasCorruptRecord)
        // Corrupt bytes are never silently overwritten.
        XCTAssertFalse(store.save(
            identifier: identifier, identityFingerprint: "fp-1",
            replacingExisting: false))
        XCTAssertTrue(store.save(
            identifier: identifier, identityFingerprint: "fp-1",
            replacingExisting: true))
        store.clear()
        XCTAssertNil(store.loadRecord())
        XCTAssertFalse(store.hasCorruptRecord)
    }

    // MARK: Background BLE policy

    func testBackgroundRestorationAdoptsOnlyStoredPeripheral() {
        let identifier = UUID().uuidString
        let record = PeripheralIdentifierRecord(
            identifier: identifier, identityFingerprint: "fp-1",
            savedAtEpochSeconds: 0)
        XCTAssertTrue(BackgroundBLE.mayAdoptRestoredPeripheral(
            restoredIdentifier: identifier, stored: record))
        XCTAssertFalse(BackgroundBLE.mayAdoptRestoredPeripheral(
            restoredIdentifier: UUID().uuidString, stored: record))
        XCTAssertFalse(BackgroundBLE.mayAdoptRestoredPeripheral(
            restoredIdentifier: identifier, stored: nil))
        XCTAssertEqual(BackgroundBLE.backgroundMode, "bluetooth-central")
        XCTAssertTrue(BackgroundBLE.restoredLinkRequiresFreshAuthentication)
        XCTAssertFalse(BackgroundBLE.backgroundCaptureAllowed)
    }
}
