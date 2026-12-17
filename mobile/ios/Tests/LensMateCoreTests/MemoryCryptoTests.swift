import XCTest
@testable import LensMateCore
import LensMateSecurity

#if canImport(CryptoKit)
import CryptoKit
#endif

final class MemoryCryptoTests: XCTestCase {
    private struct FixedKeyProvider: MemoryKeyProviding {
        let keyData: Data
        func memoryKeyData() throws -> Data { keyData }
    }

    private func makeRecordCipher(keyByte: UInt8 = 0x2A) -> MemoryRecordCipher {
        MemoryRecordCipher(
            cipher: CryptoKitMemoryCipher(
                keyProvider: FixedKeyProvider(
                    keyData: Data(repeating: keyByte, count: CryptoKitMemoryCipher.keyBytes)
                )
            )
        )
    }

    private func requireCryptoKit() throws {
        #if !canImport(CryptoKit)
        throw XCTSkip("CryptoKit unavailable on this platform")
        #endif
    }

    func testSealOpenRoundTripKeepsRecordCiphertextOnly() throws {
        try requireCryptoKit()
        let recordCipher = makeRecordCipher()
        let payload = MemoryPayload(
            note: "A saved note.",
            photoData: Data([0xFF, 0xD8, 0xFF, 0xE0]),
            answerText: "A short answer."
        )
        let record = try recordCipher.sealRecord(payload, label: "Saved item")
        // Ciphertext only: neither note nor answer appears in the record.
        XCTAssertNil(record.ciphertext.range(of: Data("A saved note.".utf8)))
        XCTAssertNil(record.ciphertext.range(of: Data("A short answer.".utf8)))
        // Combined box overhead: nonce + tag around the plaintext.
        XCTAssertGreaterThan(
            record.ciphertext.count,
            CryptoKitMemoryCipher.nonceBytes + CryptoKitMemoryCipher.tagBytes
        )
        XCTAssertEqual(try recordCipher.openRecord(record), payload)
    }

    func testTamperedCiphertextFailsToOpen() throws {
        try requireCryptoKit()
        let recordCipher = makeRecordCipher()
        let record = try recordCipher.sealRecord(
            MemoryPayload(note: "A saved note."),
            label: "Saved item"
        )
        var tampered = record.ciphertext
        tampered[tampered.count - 1] ^= 0xFF
        let tamperedRecord = MemoryRecord(
            id: record.id,
            createdAt: record.createdAt,
            ciphertext: tampered,
            label: record.label
        )
        XCTAssertThrowsError(try recordCipher.openRecord(tamperedRecord)) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .openFailed)
        }
    }

    func testCiphertextCannotMoveToAnotherRecord() throws {
        try requireCryptoKit()
        let recordCipher = makeRecordCipher()
        let record = try recordCipher.sealRecord(
            MemoryPayload(note: "A saved note."),
            label: "Saved item"
        )
        let transplanted = MemoryRecord(
            id: UUID(),
            createdAt: record.createdAt,
            ciphertext: record.ciphertext,
            label: record.label
        )
        XCTAssertThrowsError(try recordCipher.openRecord(transplanted)) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .openFailed)
        }
    }

    func testWrongKeyFailsToOpen() throws {
        try requireCryptoKit()
        let record = try makeRecordCipher(keyByte: 0x2A).sealRecord(
            MemoryPayload(note: "A saved note."),
            label: "Saved item"
        )
        XCTAssertThrowsError(try makeRecordCipher(keyByte: 0x2B).openRecord(record)) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .openFailed)
        }
    }

    func testInvalidKeyLengthAndShortCiphertextAreRejected() throws {
        try requireCryptoKit()
        let shortKeyCipher = CryptoKitMemoryCipher(
            keyProvider: FixedKeyProvider(keyData: Data(repeating: 0x01, count: 16))
        )
        XCTAssertThrowsError(
            try shortKeyCipher.seal(Data("x".utf8), associatedData: Data())
        ) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .invalidKeyLength)
        }
        let cipher = CryptoKitMemoryCipher(
            keyProvider: FixedKeyProvider(
                keyData: Data(repeating: 0x2A, count: CryptoKitMemoryCipher.keyBytes)
            )
        )
        XCTAssertThrowsError(
            try cipher.open(Data(repeating: 0x00, count: 8), associatedData: Data())
        ) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .ciphertextTooShort)
        }
        XCTAssertThrowsError(
            try cipher.seal(Data(), associatedData: Data())
        ) { error in
            XCTAssertEqual(error as? MemoryCryptoError, .emptyPlaintext)
        }
    }

    func testSamePlaintextSealsDifferentlyEachTime() throws {
        try requireCryptoKit()
        let cipher = CryptoKitMemoryCipher(
            keyProvider: FixedKeyProvider(
                keyData: Data(repeating: 0x2A, count: CryptoKitMemoryCipher.keyBytes)
            )
        )
        let plaintext = Data("A saved note.".utf8)
        let first = try cipher.seal(plaintext, associatedData: Data("record".utf8))
        let second = try cipher.seal(plaintext, associatedData: Data("record".utf8))
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(
            try cipher.open(first, associatedData: Data("record".utf8)),
            plaintext
        )
    }
}
