import Foundation
import LensMateCore

// GATT profile + fragment layer mirror of docs/ble-gatt.md and the
// firmware pure logic in firmware/components/lm_core/include/lm_ble_frag.h.
// If this file, the doc, and the firmware header disagree, the doc and
// firmware header win and this file is the bug.
//
// Pure logic only: no CoreBluetooth import, so it is unit-testable
// without a radio (Tests/LensMateCoreTests/BLEFragmentTests.swift).
// NOT compiled in this repository's Linux CI (no Swift toolchain) and
// never run against real glasses.

/// Permanent wire identifiers (docs/ble-gatt.md). Never reuse; changing
/// one strands already-paired phones.
public enum LensMateGATT {
    public static let serviceUUIDString = "212dbe3e-a9b0-4235-9ccc-4ee6e546084b"
    public static let phoneToGlassesUUIDString = "409f2979-8423-401f-9800-16d50333ce2e"
    public static let glassesToPhoneUUIDString = "366d8ddd-309a-4296-ba2d-d9f7d43deded"

    public static let fragmentHeaderBytes = 8
    public static let fragmentVersion: UInt8 = 1
    /// BLE minimum ATT MTU. The design is correct here, merely slow.
    public static let minimumATTMTU = 23
    /// Recommended media_chunk data size to negotiate in media_metadata
    /// (protocol cap is ProtocolConstants.maxChunkDataBytes).
    /// TODO(bench): tune chunk size / ack cadence from measured throughput.
    public static let recommendedChunkDataBytes = 4096

    /// Fragment payload capacity at a negotiated ATT MTU (ATT value is
    /// MTU - 3; the fragment header takes 8 more). Nil below the minimum.
    public static func fragmentPayloadCapacity(attMTU: Int) -> Int? {
        guard attMTU >= minimumATTMTU else { return nil }
        return attMTU - 3 - fragmentHeaderBytes
    }
}

/// Scheduling channel. Control may interleave between bulk fragments so
/// cancel/stop_speech never wait behind a whole media chunk. Channel is
/// a scheduling hint only, never an authorization signal.
public enum BLEChannel: UInt8, Sendable, Equatable {
    case control = 0
    case bulk = 1
}

public enum BLEFragmentError: Error, Sendable, Equatable {
    case invalidFrameLength(Int)
    case invalidMTU(Int)
    case malformedFragment
    case gap
    case oversizeDeclaredLength(Int)
}

/// Slices one opaque protocol frame into ATT values (header + slice).
/// The frame must already be encoded (and, for session traffic, sealed)
/// by the protocol layer; this type never parses it.
public struct BLEFragmenter: Sendable {
    public let channel: BLEChannel
    public let frameID: UInt16
    public let frameLength: Int
    public let payloadCapacity: Int
    public var fragmentCount: Int {
        (frameLength + payloadCapacity - 1) / payloadCapacity
    }

    public init(channel: BLEChannel, frameID: UInt16, frameLength: Int, attMTU: Int) throws {
        guard frameLength >= 1, frameLength <= ProtocolConstants.maxFrameBytes else {
            throw BLEFragmentError.invalidFrameLength(frameLength)
        }
        guard let capacity = LensMateGATT.fragmentPayloadCapacity(attMTU: attMTU) else {
            throw BLEFragmentError.invalidMTU(attMTU)
        }
        self.channel = channel
        self.frameID = frameID
        self.frameLength = frameLength
        self.payloadCapacity = capacity
    }

    /// ATT value for fragment `index` of `frame` (frame.count must equal
    /// frameLength). Nil when index is out of range.
    public func fragment(index: Int, of frame: Data) -> Data? {
        guard frame.count == frameLength, index >= 0, index < fragmentCount else {
            return nil
        }
        let offset = index * payloadCapacity
        let length = min(payloadCapacity, frameLength - offset)
        var flags: UInt8 = 0
        if index == 0 { flags |= 0x02 } // FIRST
        if index == fragmentCount - 1 { flags |= 0x01 } // LAST
        var header = Data(count: LensMateGATT.fragmentHeaderBytes)
        header[0] = (LensMateGATT.fragmentVersion << 6) | (channel.rawValue << 4) | flags
        header[1] = 0
        header[2] = UInt8(frameID >> 8)
        header[3] = UInt8(frameID & 0xFF)
        header[4] = UInt8(index >> 8)
        header[5] = UInt8(index & 0xFF)
        header[6] = UInt8(frameLength >> 8)
        header[7] = UInt8(frameLength & 0xFF)
        return header + frame.subdata(in: offset..<(offset + length))
    }
}

public enum BLEReassemblyStatus: Sendable, Equatable {
    case inProgress
    case complete(Data)
    case duplicate
    /// FIRST of a new frame dropped a partial frame; new frame started.
    case restarted
}

/// Reassembles fragments on one channel into exactly one protocol frame.
/// Mirrors lm_ble_rx_feed in firmware: strict in-order acceptance,
/// duplicates ignored, gaps/violations throw and drop the partial frame.
/// The caller tears the session down on a throw; there is deliberately
/// no resync-by-scanning (docs/ble-gatt.md).
public struct BLEReassembler: Sendable {
    public let channel: BLEChannel
    public let capacity: Int
    public private(set) var droppedFrames = 0

    private var active = false
    private var frameID: UInt16 = 0
    private var totalLength = 0
    private var nextIndex = 0
    private var fragmentLength = 0
    private var buffer = Data()

    public init(channel: BLEChannel, capacity: Int = ProtocolConstants.maxFrameBytes) {
        self.channel = channel
        self.capacity = min(max(capacity, 1), ProtocolConstants.maxFrameBytes)
    }

    public mutating func reset() {
        active = false
        frameID = 0
        totalLength = 0
        nextIndex = 0
        fragmentLength = 0
        buffer = Data()
    }

    private mutating func fail(_ error: BLEFragmentError) -> BLEFragmentError {
        if active { droppedFrames += 1 }
        reset()
        return error
    }

    public mutating func feed(_ attValue: Data) throws -> BLEReassemblyStatus {
        let bytes = [UInt8](attValue)
        guard bytes.count > LensMateGATT.fragmentHeaderBytes else {
            throw fail(.malformedFragment)
        }
        let b0 = bytes[0]
        let version = b0 >> 6
        let channelRaw = (b0 >> 4) & 0x03
        let first = b0 & 0x02 != 0
        let last = b0 & 0x01 != 0
        guard version == LensMateGATT.fragmentVersion,
              channelRaw == channel.rawValue,
              b0 & 0x0C == 0,
              bytes[1] == 0
        else { throw fail(.malformedFragment) }
        let incomingFrameID = (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
        let index = (Int(bytes[4]) << 8) | Int(bytes[5])
        let declaredTotal = (Int(bytes[6]) << 8) | Int(bytes[7])
        let payloadLength = bytes.count - LensMateGATT.fragmentHeaderBytes
        guard declaredTotal >= 1, payloadLength <= declaredTotal else {
            throw fail(.malformedFragment)
        }
        guard declaredTotal <= capacity else {
            throw fail(.oversizeDeclaredLength(declaredTotal))
        }

        var restarted = false
        if first {
            guard index == 0 else { throw fail(.malformedFragment) }
            if active, incomingFrameID == frameID, declaredTotal == totalLength {
                return .duplicate
            }
            if active {
                droppedFrames += 1
                restarted = true
            }
            active = true
            frameID = incomingFrameID
            totalLength = declaredTotal
            nextIndex = 0
            fragmentLength = payloadLength
            buffer = Data()
            buffer.reserveCapacity(declaredTotal)
        } else {
            guard active, incomingFrameID == frameID, declaredTotal == totalLength else {
                throw fail(.malformedFragment)
            }
            if index < nextIndex { return .duplicate }
            guard index == nextIndex else { throw fail(.gap) }
        }

        let completes = buffer.count + payloadLength == totalLength
        guard buffer.count + payloadLength <= totalLength, last == completes else {
            throw fail(.malformedFragment)
        }
        if !last, payloadLength != fragmentLength { throw fail(.malformedFragment) }
        if last, payloadLength > fragmentLength { throw fail(.malformedFragment) }

        buffer.append(contentsOf: bytes[LensMateGATT.fragmentHeaderBytes...])
        nextIndex += 1
        if !last {
            return restarted ? .restarted : .inProgress
        }
        let frame = buffer
        reset()
        return .complete(frame)
    }
}
