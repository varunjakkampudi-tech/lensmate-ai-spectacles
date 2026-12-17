import XCTest
@testable import LensMateCore
import LensMateAudio

final class DeviceStateTests: XCTestCase {
    private func paired(muted: Bool = false, privateAudio: Bool = true) -> DeviceState {
        var device = deviceTransition(DeviceState(), .startPairing)
        device = deviceTransition(device, .pairSuccess(deviceID: "glasses-1", batteryPercent: 80))
        device = deviceTransition(device, .setMuted(muted))
        device = deviceTransition(device, .setPrivateAudio(privateAudio))
        return device
    }

    func testMuteRefusesAskBeforeCapture() {
        XCTAssertNotNil(paired(muted: true).askBlockReason)
        XCTAssertNil(paired().askBlockReason)
    }

    func testDisconnectEndsCaptureAndPrivateAudio() {
        var device = paired()
        device = deviceTransition(device, .setCaptureState(.playingAnswer))
        device = deviceTransition(device, .disconnect())
        XCTAssertEqual(device.link, .disconnected)
        XCTAssertFalse(device.privateAudioConnected)
        XCTAssertEqual(device.captureState, .idle)
    }

    func testIllegalTransitionsAreNoOps() {
        let device = DeviceState()
        XCTAssertEqual(deviceTransition(device, .disconnect()), device)
        XCTAssertEqual(deviceTransition(device, .setMuted(true)), device)
    }

    func testMutingStopsListening() {
        var device = paired()
        device = deviceTransition(device, .setCaptureState(.listening))
        device = deviceTransition(device, .setMuted(true))
        XCTAssertEqual(device.captureState, .idle)
    }

    func testPlaybackNeverUsesPhoneSpeaker() {
        XCTAssertEqual(
            playbackDecision(device: paired(), currentRoute: .phoneSpeaker),
            .textOnly(reason: "Audio route is not private. Showing the answer as text.")
        )
        XCTAssertEqual(
            playbackDecision(device: paired(), currentRoute: .glasses),
            .speak(route: .glasses)
        )
        if case .speak = playbackDecision(device: paired(privateAudio: false), currentRoute: .glasses) {
            XCTFail("Disconnected private audio must fail closed to text")
        }
    }

    func testRouteDropMidPlaybackStopsSpeech() {
        XCTAssertEqual(routeChangeAction(device: paired(), newRoute: .receiver), .stopAndShowText)
        XCTAssertEqual(routeChangeAction(device: paired(), newRoute: .glasses), .continueSpeaking)
    }
}
