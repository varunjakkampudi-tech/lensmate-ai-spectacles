import XCTest
@testable import LensMateCore
import LensMateBroker

final class BrokerClientTests: XCTestCase {
    private final class StubTransport: BrokerHTTPTransport, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var requestCount = 0
        private(set) var lastRequest: URLRequest?
        var statusCode = 200
        var responseBody = Data(#"{"answer":"A short answer.","stored":false}"#.utf8)

        func data(for request: URLRequest) async throws -> (Data, URLResponse) {
            let (status, body) = lock.withLock {
                requestCount += 1
                lastRequest = request
                return (statusCode, responseBody)
            }
            let response = HTTPURLResponse(
                url: request.url ?? URL(string: "https://broker.example.invalid")!,
                statusCode: status,
                httpVersion: nil,
                headerFields: nil
            )!
            return (body, response)
        }
    }

    private final class CountingTokenProvider: BrokerTokenProviding, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var callCount = 0
        var token: String? = "test-device-token"

        func brokerToken() async throws -> String {
            let value = lock.withLock {
                callCount += 1
                return token
            }
            guard let value else { throw BrokerError.tokenUnavailable }
            return value
        }
    }

    private func paired(muted: Bool = false) -> DeviceState {
        var device = deviceTransition(DeviceState(), .startPairing)
        device = deviceTransition(device, .pairSuccess(deviceID: "glasses-1", batteryPercent: 80))
        device = deviceTransition(device, .setMuted(muted))
        return device
    }

    private func makeClient(
        baseURL: String = "https://broker.example.invalid",
        transport: StubTransport,
        tokenProvider: CountingTokenProvider
    ) -> URLSessionBrokerClient {
        URLSessionBrokerClient(
            baseURL: URL(string: baseURL)!,
            tokenProvider: tokenProvider,
            transport: transport
        )
    }

    func testMutedAskRefusedBeforeTokenOrNetwork() async {
        let transport = StubTransport()
        let tokenProvider = CountingTokenProvider()
        let client = makeClient(transport: transport, tokenProvider: tokenProvider)
        do {
            _ = try await client.ask(
                BrokerAskRequest(question: "What is this?"),
                device: paired(muted: true),
                consent: .grantedForSingleSend()
            )
            XCTFail("Muted ask must be refused")
        } catch let error as BrokerError {
            guard case .deviceBlocked = error else {
                return XCTFail("Expected deviceBlocked, got \(error)")
            }
        } catch {
            XCTFail("Unexpected error \(error)")
        }
        XCTAssertEqual(tokenProvider.callCount, 0)
        XCTAssertEqual(transport.requestCount, 0)
    }

    func testMissingOrExpiredConsentRefusedBeforeTokenOrNetwork() async {
        let transport = StubTransport()
        let tokenProvider = CountingTokenProvider()
        let client = makeClient(transport: transport, tokenProvider: tokenProvider)
        let expired = BrokerConsent.grantedForSingleSend(
            at: Date().addingTimeInterval(-3600),
            validFor: 60
        )
        for consent in [nil, expired] as [BrokerConsent?] {
            do {
                _ = try await client.ask(
                    BrokerAskRequest(question: "What is this?"),
                    device: paired(),
                    consent: consent
                )
                XCTFail("Ask without valid consent must be refused")
            } catch let error as BrokerError {
                XCTAssertEqual(error, .consentMissingOrExpired)
            } catch {
                XCTFail("Unexpected error \(error)")
            }
        }
        XCTAssertEqual(tokenProvider.callCount, 0)
        XCTAssertEqual(transport.requestCount, 0)
    }

    func testPlainHTTPBaseURLIsRefused() async {
        let transport = StubTransport()
        let tokenProvider = CountingTokenProvider()
        let client = makeClient(
            baseURL: "http://broker.example.invalid",
            transport: transport,
            tokenProvider: tokenProvider
        )
        do {
            _ = try await client.ask(
                BrokerAskRequest(question: "What is this?"),
                device: paired(),
                consent: .grantedForSingleSend()
            )
            XCTFail("Plain HTTP must be refused")
        } catch let error as BrokerError {
            XCTAssertEqual(error, .insecureBaseURL)
        } catch {
            XCTFail("Unexpected error \(error)")
        }
        XCTAssertEqual(transport.requestCount, 0)
    }

    func testConsentedAskSendsBearerTokenAndDecodesAnswer() async throws {
        let transport = StubTransport()
        let tokenProvider = CountingTokenProvider()
        let client = makeClient(transport: transport, tokenProvider: tokenProvider)
        let response = try await client.ask(
            BrokerAskRequest(question: "What is this?"),
            device: paired(),
            consent: .grantedForSingleSend()
        )
        XCTAssertEqual(response.answerText, "A short answer.")
        XCTAssertEqual(transport.requestCount, 1)
        let sent = try XCTUnwrap(transport.lastRequest)
        XCTAssertEqual(sent.httpMethod, "POST")
        XCTAssertEqual(
            sent.value(forHTTPHeaderField: "Authorization"),
            "Bearer test-device-token"
        )
        let body = try XCTUnwrap(sent.httpBody)
        let decoded = try JSONDecoder().decode(BrokerAskRequest.self, from: body)
        XCTAssertTrue(decoded.cloudConsentGranted)
        XCTAssertEqual(decoded.question, "What is this?")
    }

    func testHTTPErrorSurfacesStatusOnly() async {
        let transport = StubTransport()
        transport.statusCode = 500
        transport.responseBody = Data("server detail that must not surface".utf8)
        let tokenProvider = CountingTokenProvider()
        let client = makeClient(transport: transport, tokenProvider: tokenProvider)
        do {
            _ = try await client.ask(
                BrokerAskRequest(question: "What is this?"),
                device: paired(),
                consent: .grantedForSingleSend()
            )
            XCTFail("HTTP 500 must throw")
        } catch let error as BrokerError {
            XCTAssertEqual(error, .httpStatus(500))
            XCTAssertFalse(String(describing: error).contains("server detail"))
            XCTAssertFalse(String(describing: error).contains("test-device-token"))
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testMissingTokenFailsClosed() async {
        let transport = StubTransport()
        let tokenProvider = CountingTokenProvider()
        tokenProvider.token = nil
        let client = makeClient(transport: transport, tokenProvider: tokenProvider)
        do {
            _ = try await client.ask(
                BrokerAskRequest(question: "What is this?"),
                device: paired(),
                consent: .grantedForSingleSend()
            )
            XCTFail("Missing token must throw")
        } catch let error as BrokerError {
            XCTAssertEqual(error, .tokenUnavailable)
        } catch {
            XCTFail("Unexpected error \(error)")
        }
        XCTAssertEqual(transport.requestCount, 0)
    }
}
