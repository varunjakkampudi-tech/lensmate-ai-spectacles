import XCTest
import LensMateBLE
import LensMateCore

// Fragment-layer mirror tests (docs/ble-gatt.md). These pin the same
// numbers as the firmware host tests (test_ble_fragmentation in
// firmware/host-tests/test_main.c): if Swift and C disagree, one of
// them is the bug. Not compiled in Linux CI (no Swift toolchain);
// run with `swift test` in mobile/ios on a Mac.
final class BLEFragmentTests: XCTestCase {
    func testUUIDsAndCapacities() {
        XCTAssertEqual(
            LensMateGATT.serviceUUIDString, "212dbe3e-a9b0-4235-9ccc-4ee6e546084b")
        XCTAssertEqual(
            LensMateGATT.phoneToGlassesUUIDString,
            "409f2979-8423-401f-9800-16d50333ce2e")
        XCTAssertEqual(
            LensMateGATT.glassesToPhoneUUIDString,
            "366d8ddd-309a-4296-ba2d-d9f7d43deded")
        XCTAssertNil(LensMateGATT.fragmentPayloadCapacity(attMTU: 22))
        XCTAssertEqual(LensMateGATT.fragmentPayloadCapacity(attMTU: 23), 12)
        XCTAssertEqual(LensMateGATT.fragmentPayloadCapacity(attMTU: 185), 174)
        XCTAssertEqual(LensMateGATT.fragmentPayloadCapacity(attMTU: 247), 236)
        XCTAssertEqual(LensMateGATT.fragmentPayloadCapacity(attMTU: 512), 501)
        XCTAssertLessThanOrEqual(
            LensMateGATT.recommendedChunkDataBytes,
            ProtocolConstants.maxChunkDataBytes)
    }

    func testRoundTripAcrossMTUsAndLengths() throws {
        let frame = Data((0..<ProtocolConstants.maxFrameBytes).map {
            UInt8(($0 * 31 + 7) & 0xFF)
        })
        for mtu in [23, 185, 247, 512] {
            for length in [1, 36, 501, 4164, 8260, 16384] {
                let channel: BLEChannel = length % 2 == 0 ? .bulk : .control
                let slice = frame.prefix(length)
                let fragmenter = try BLEFragmenter(
                    channel: channel, frameID: 0xBEEF, frameLength: length, attMTU: mtu)
                var reassembler = BLEReassembler(channel: channel)
                var status: BLEReassemblyStatus = .inProgress
                for index in 0..<fragmenter.fragmentCount {
                    let attValue = try XCTUnwrap(fragmenter.fragment(index: index, of: Data(slice)))
                    XCTAssertLessThanOrEqual(attValue.count, mtu - 3)
                    status = try reassembler.feed(attValue)
                    if index + 1 < fragmenter.fragmentCount {
                        XCTAssertEqual(status, .inProgress)
                    }
                }
                XCTAssertEqual(status, .complete(Data(slice)))
            }
        }
    }

    func testHeaderLayoutPinned() throws {
        let frame = Data(repeating: 0xAB, count: 1000)
        let fragmenter = try BLEFragmenter(
            channel: .bulk, frameID: 0x0102, frameLength: 1000, attMTU: 512)
        let first = try XCTUnwrap(fragmenter.fragment(index: 0, of: frame))
        XCTAssertEqual(first[0], 0x52) // v1, bulk, FIRST
        XCTAssertEqual(first[1], 0)
        XCTAssertEqual(first[2], 0x01)
        XCTAssertEqual(first[3], 0x02)
        XCTAssertEqual(first[6], 0x03)
        XCTAssertEqual(first[7], 0xE8) // 1000
        XCTAssertEqual(first.count, 8 + 501)
        let last = try XCTUnwrap(fragmenter.fragment(index: 1, of: frame))
        XCTAssertEqual(last[0], 0x51) // v1, bulk, LAST
        XCTAssertEqual(last.count, 8 + 499)
        XCTAssertNil(fragmenter.fragment(index: 2, of: frame))
    }

    func testControlInterleavesBulk() throws {
        let bulkFrame = Data(repeating: 0x11, count: 8260)
        let controlFrame = Data(repeating: 0x22, count: 36)
        let bulk = try BLEFragmenter(
            channel: .bulk, frameID: 10, frameLength: bulkFrame.count, attMTU: 247)
        let control = try BLEFragmenter(
            channel: .control, frameID: 11, frameLength: controlFrame.count, attMTU: 247)
        var bulkRx = BLEReassembler(channel: .bulk)
        var controlRx = BLEReassembler(channel: .control)
        XCTAssertEqual(
            try bulkRx.feed(XCTUnwrap(bulk.fragment(index: 0, of: bulkFrame))),
            .inProgress)
        XCTAssertEqual(
            try controlRx.feed(XCTUnwrap(control.fragment(index: 0, of: controlFrame))),
            .complete(controlFrame))
        var status: BLEReassemblyStatus = .inProgress
        for index in 1..<bulk.fragmentCount {
            status = try bulkRx.feed(XCTUnwrap(bulk.fragment(index: index, of: bulkFrame)))
        }
        XCTAssertEqual(status, .complete(bulkFrame))
    }

    func testDuplicateGapAndRestart() throws {
        let frame = Data(repeating: 0x33, count: 1000)
        let fragmenter = try BLEFragmenter(
            channel: .bulk, frameID: 20, frameLength: 1000, attMTU: 247)
        var rx = BLEReassembler(channel: .bulk)
        let first = try XCTUnwrap(fragmenter.fragment(index: 0, of: frame))
        XCTAssertEqual(try rx.feed(first), .inProgress)
        XCTAssertEqual(try rx.feed(first), .duplicate)
        // Gap: skip index 1. Throws and drops the partial frame.
        XCTAssertThrowsError(
            try rx.feed(XCTUnwrap(fragmenter.fragment(index: 2, of: frame)))
        ) { XCTAssertEqual($0 as? BLEFragmentError, .gap) }
        XCTAssertEqual(rx.droppedFrames, 1)
        // No resync: the missing continuation is still an error.
        XCTAssertThrowsError(
            try rx.feed(XCTUnwrap(fragmenter.fragment(index: 1, of: frame))))
        // FIRST of a new frame drops a partial and restarts.
        XCTAssertEqual(try rx.feed(first), .inProgress)
        let next = try BLEFragmenter(
            channel: .bulk, frameID: 21, frameLength: 1000, attMTU: 247)
        XCTAssertEqual(
            try rx.feed(XCTUnwrap(next.fragment(index: 0, of: frame))), .restarted)
        XCTAssertEqual(rx.droppedFrames, 2)
    }

    func testViolationsThrow() throws {
        let frame = Data(repeating: 0x44, count: 100)
        var rx = BLEReassembler(channel: .control, capacity: 128)
        // Wrong channel.
        let bulk = try BLEFragmenter(
            channel: .bulk, frameID: 30, frameLength: 100, attMTU: 247)
        XCTAssertThrowsError(try rx.feed(XCTUnwrap(bulk.fragment(index: 0, of: frame))))
        // Declared length beyond buffer capacity: never truncated.
        let big = try BLEFragmenter(
            channel: .control, frameID: 30, frameLength: 1000, attMTU: 247)
        let bigFrame = Data(repeating: 0x44, count: 1000)
        XCTAssertThrowsError(
            try rx.feed(XCTUnwrap(big.fragment(index: 0, of: bigFrame)))
        ) { XCTAssertEqual($0 as? BLEFragmentError, .oversizeDeclaredLength(1000)) }
        // Reserved bit, bad version, reserved byte, truncated value.
        let control = try BLEFragmenter(
            channel: .control, frameID: 30, frameLength: 100, attMTU: 247)
        var att = try XCTUnwrap(control.fragment(index: 0, of: frame))
        att[0] |= 0x04
        XCTAssertThrowsError(try rx.feed(att))
        att = try XCTUnwrap(control.fragment(index: 0, of: frame))
        att[0] = (att[0] & 0x3F) | 0x80
        XCTAssertThrowsError(try rx.feed(att))
        att = try XCTUnwrap(control.fragment(index: 0, of: frame))
        att[1] = 1
        XCTAssertThrowsError(try rx.feed(att))
        XCTAssertThrowsError(try rx.feed(Data(count: 8)))
    }

    func testFragmenterValidation() {
        XCTAssertThrowsError(
            try BLEFragmenter(channel: .control, frameID: 1, frameLength: 0, attMTU: 247))
        XCTAssertThrowsError(
            try BLEFragmenter(
                channel: .control, frameID: 1,
                frameLength: ProtocolConstants.maxFrameBytes + 1, attMTU: 247))
        XCTAssertThrowsError(
            try BLEFragmenter(channel: .control, frameID: 1, frameLength: 36, attMTU: 22))
    }
}
