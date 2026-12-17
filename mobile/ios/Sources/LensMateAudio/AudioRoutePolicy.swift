import Foundation
import LensMateCore

/// Private-audio fail-closed policy. Answers may play ONLY through the
/// glasses (or another owner-verified private route). If that route is
/// missing or drops mid-playback, speech stops and the answer is shown as
/// text. Falling back to the phone speaker is forbidden by product rule and
/// must be impossible in code, not merely unlikely.
public enum AudioRoute: String, Sendable, Equatable {
    case glasses
    case verifiedPrivateAccessory
    case phoneSpeaker
    case receiver
    case unknown
}

public enum PlaybackDecision: Sendable, Equatable {
    case speak(route: AudioRoute)
    case textOnly(reason: String)
}

public func playbackDecision(device: DeviceState, currentRoute: AudioRoute) -> PlaybackDecision {
    guard device.isPaired else {
        return .textOnly(reason: "Glasses are not connected. Showing the answer as text.")
    }
    guard device.privateAudioConnected else {
        return .textOnly(reason: "Private audio is disconnected. Showing the answer as text.")
    }
    switch currentRoute {
    case .glasses, .verifiedPrivateAccessory:
        return .speak(route: currentRoute)
    case .phoneSpeaker, .receiver, .unknown:
        return .textOnly(reason: "Audio route is not private. Showing the answer as text.")
    }
}

/// What to do when the route changes during playback.
public enum RouteChangeAction: Sendable, Equatable {
    case continueSpeaking
    case stopAndShowText
}

public func routeChangeAction(device: DeviceState, newRoute: AudioRoute) -> RouteChangeAction {
    switch playbackDecision(device: device, currentRoute: newRoute) {
    case .speak: return .continueSpeaking
    case .textOnly: return .stopAndShowText
    }
}
