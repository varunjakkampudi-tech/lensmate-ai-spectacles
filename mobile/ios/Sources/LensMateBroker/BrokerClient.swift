import Foundation
import LensMateCore

// Broker client boundary. The phone never holds provider API keys; it
// sends one deliberate, owner-consented ask to the broker with a device
// token read from the Keychain boundary (LensMateSecurity provides the
// production conformance). Nothing in this module logs: request bodies,
// answers, and the token must never reach a log, error description, or
// analytics event.
//
// Endpoint path and JSON field names are confirmed against
// `broker/src/app.mjs` + `broker/src/validate.mjs` in this repo
// (POST v1/ask, consentToCloud/question/imageDataUrl -> answer).
// This code has not been compiled or run against a live broker in
// this repository's Linux CI; first check is `swift test` on a Mac.

/// Per-send cloud consent. There is deliberately no "always allow"
/// value: the UI must create one of these only from an explicit owner
/// action for this send, and it expires quickly so a stale consent
/// cannot authorise a later request.
public struct BrokerConsent: Sendable, Equatable {
    public let grantedAt: Date
    public let expiresAt: Date

    private init(grantedAt: Date, expiresAt: Date) {
        self.grantedAt = grantedAt
        self.expiresAt = expiresAt
    }

    /// Record consent the owner just gave for a single send.
    public static func grantedForSingleSend(
        at grantedAt: Date = Date(),
        validFor: TimeInterval = 300
    ) -> BrokerConsent {
        BrokerConsent(grantedAt: grantedAt, expiresAt: grantedAt.addingTimeInterval(validFor))
    }

    func isValid(at now: Date) -> Bool {
        // Reject expired consent and consent dated implausibly far in
        // the future (clock manipulation must fail closed, not open).
        now >= grantedAt.addingTimeInterval(-60) && now <= expiresAt
    }
}

/// Source of the broker device token. Production conformance reads the
/// Keychain (`SecretAccount.brokerDeviceToken`); tests use a fake.
/// Implementations must never log or persist the token elsewhere.
public protocol BrokerTokenProviding: Sendable {
    func brokerToken() async throws -> String
}

/// Wire shape confirmed against `broker/src/validate.mjs`:
/// `{ consentToCloud: true, question, imageDataUrl }` where the image
/// is a JPEG/PNG/WebP data URL (magic-byte sniffed server-side). The
/// broker requires an image; a text-only ask is refused server-side.
public struct BrokerAskRequest: Codable, Sendable, Equatable {
    public var question: String
    /// JPEG bytes of the deliberate capture. Never populate from
    /// ambient capture. Encoded on the wire as `imageDataUrl`.
    public var imageJPEG: Data?
    /// Always true on the wire: a request is only built after consent.
    public var cloudConsentGranted: Bool

    public init(question: String, imageJPEG: Data? = nil) {
        self.question = question
        self.imageJPEG = imageJPEG
        self.cloudConsentGranted = true
    }

    private enum CodingKeys: String, CodingKey {
        case question
        case consentToCloud
        case imageDataUrl
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(question, forKey: .question)
        try container.encode(cloudConsentGranted, forKey: .consentToCloud)
        if let imageJPEG {
            let dataURL = "data:image/jpeg;base64," + imageJPEG.base64EncodedString()
            try container.encode(dataURL, forKey: .imageDataUrl)
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        question = try container.decode(String.self, forKey: .question)
        cloudConsentGranted = try container.decode(Bool.self, forKey: .consentToCloud)
        if let dataURL = try container.decodeIfPresent(String.self, forKey: .imageDataUrl),
           let comma = dataURL.firstIndex(of: ",") {
            imageJPEG = Data(base64Encoded: String(dataURL[dataURL.index(after: comma)...]))
        } else {
            imageJPEG = nil
        }
    }
}

/// Broker success body (`broker/src/app.mjs`): `{ answer, provider,
/// providerMode, model, stored: false, usage, requestId }`. Only the
/// answer is decoded; the rest is deliberately not surfaced.
public struct BrokerAskResponse: Codable, Sendable, Equatable {
    public var answerText: String
    public init(answerText: String) {
        self.answerText = answerText
    }

    private enum CodingKeys: String, CodingKey {
        case answerText = "answer"
    }
}

/// Typed broker failures. Cases carry status codes and fixed strings
/// only — never the token, request body, answer, or a server body,
/// which could echo any of them back.
public enum BrokerError: Error, Sendable, Equatable {
    case invalidBaseURL
    case insecureBaseURL
    case consentMissingOrExpired
    /// Ask refused before capture/network, e.g. microphone muted.
    case deviceBlocked(String)
    case tokenUnavailable
    case transportFailed
    case httpStatus(Int)
    case responseTooLarge
    case invalidResponse
}

public protocol BrokerClient: Sendable {
    /// Send one consented ask. Implementations must refuse, before any
    /// token lookup or network traffic, when consent is missing/expired
    /// or the device state blocks the ask (including physical mute).
    func ask(
        _ request: BrokerAskRequest,
        device: DeviceState,
        consent: BrokerConsent?
    ) async throws -> BrokerAskResponse
}

/// HTTP transport seam so consent gating is testable without a network.
/// The production conformance is `URLSessionBrokerTransport`.
public protocol BrokerHTTPTransport: Sendable {
    func data(for request: URLRequest) async throws -> (Data, URLResponse)
}

public struct URLSessionBrokerTransport: BrokerHTTPTransport {
    private let session: URLSession

    public init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            // Ephemeral: no cookie jar, no shared cache, nothing about
            // an ask persists in URL loading storage.
            let configuration = URLSessionConfiguration.ephemeral
            configuration.httpCookieStorage = nil
            configuration.urlCache = nil
            configuration.waitsForConnectivity = false
            self.session = URLSession(configuration: configuration)
        }
    }

    public func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        try await session.data(for: request)
    }
}

public struct URLSessionBrokerClient: BrokerClient {
    public let baseURL: URL
    /// Confirmed against `broker/src/app.mjs` routes.
    public let askPath: String
    public let timeout: TimeInterval
    public let maxResponseBytes: Int
    private let tokenProvider: any BrokerTokenProviding
    private let transport: any BrokerHTTPTransport
    private let now: @Sendable () -> Date

    public init(
        baseURL: URL,
        askPath: String = "v1/ask",
        timeout: TimeInterval = 60,
        maxResponseBytes: Int = 1_048_576,
        tokenProvider: any BrokerTokenProviding,
        transport: any BrokerHTTPTransport = URLSessionBrokerTransport(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.baseURL = baseURL
        self.askPath = askPath
        self.timeout = timeout
        self.maxResponseBytes = maxResponseBytes
        self.tokenProvider = tokenProvider
        self.transport = transport
        self.now = now
    }

    public func ask(
        _ request: BrokerAskRequest,
        device: DeviceState,
        consent: BrokerConsent?
    ) async throws -> BrokerAskResponse {
        // Fail closed, in this order, before token or network access:
        // device/mute state first, then per-send consent, then URL.
        if let reason = device.askBlockReason {
            throw BrokerError.deviceBlocked(reason)
        }
        guard let consent, consent.isValid(at: now()) else {
            throw BrokerError.consentMissingOrExpired
        }
        guard baseURL.scheme != nil, baseURL.host != nil else {
            throw BrokerError.invalidBaseURL
        }
        guard baseURL.scheme == "https" else {
            // No plain-HTTP exception, including localhost: a token and
            // a capture must never travel unencrypted by configuration.
            throw BrokerError.insecureBaseURL
        }

        let token: String
        do {
            token = try await tokenProvider.brokerToken()
        } catch {
            throw BrokerError.tokenUnavailable
        }
        guard !token.isEmpty else {
            throw BrokerError.tokenUnavailable
        }

        var urlRequest = URLRequest(
            url: baseURL.appending(path: askPath),
            timeoutInterval: timeout
        )
        urlRequest.httpMethod = "POST"
        urlRequest.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        urlRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        urlRequest.setValue("application/json", forHTTPHeaderField: "Accept")
        urlRequest.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        do {
            urlRequest.httpBody = try JSONEncoder().encode(request)
        } catch {
            throw BrokerError.invalidResponse
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await transport.data(for: urlRequest)
        } catch {
            // Deliberately drop the underlying error: its description
            // can contain the URL or other request details.
            throw BrokerError.transportFailed
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw BrokerError.invalidResponse
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            // Status only; the body is never surfaced or logged.
            throw BrokerError.httpStatus(httpResponse.statusCode)
        }
        guard data.count <= maxResponseBytes else {
            throw BrokerError.responseTooLarge
        }
        let decoded: BrokerAskResponse
        do {
            decoded = try JSONDecoder().decode(BrokerAskResponse.self, from: data)
        } catch {
            throw BrokerError.invalidResponse
        }
        guard !decoded.answerText.isEmpty else {
            throw BrokerError.invalidResponse
        }
        return decoded
    }
}
