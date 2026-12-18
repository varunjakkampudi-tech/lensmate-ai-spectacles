import LensMateCore
import SwiftUI

#if canImport(PhotosUI)
import PhotosUI
#endif

/// Deliberate ask. One capture — from the glasses control, or one
/// photo the owner explicitly chooses or takes on the phone — plus a
/// question and per-send cloud consent (default off, bound to that
/// capture and question). A phone photo is labelled as a phone photo
/// and bypasses no gate: pairing and physical mute are still checked
/// before sending. The answer is always text; speech is owner-started
/// on a verified private route only, never the phone speaker.
struct AskView: View {
    @ObservedObject var app: AppModel
    @ObservedObject var ask: AskViewModel
    #if canImport(PhotosUI)
    @State private var pickerSelection: PhotosPickerItem?
    #endif
    @State private var showingCamera = false

    var body: some View {
        Screen(title: "Ask") {
            RuledSection(title: "Capture") {
                StatusRow(
                    label: "Capture",
                    value: ask.capture?.source.label ?? "None yet")
                if let capture = ask.capture,
                   let preview = CaptureImageTranscoder.previewImage(
                    from: capture.jpegData) {
                    preview
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 180)
                        .clipShape(RoundedRectangle(
                            cornerRadius: AppTheme.cornerRadius))
                        .accessibilityLabel(capture.source.label)
                }
                Text("Use the glasses control to capture, or attach one photo from this phone. Nothing is captured in the background.")
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                #if canImport(PhotosUI)
                DeliberatePhotoPickerButton(selection: $pickerSelection)
                #endif
                #if os(iOS)
                if DeliberateCameraPicker.isCameraAvailable {
                    SecondaryButton(title: "Take one photo") {
                        showingCamera = true
                    }
                    .accessibilityHint(
                        "Opens the phone camera for one photo. No video or microphone.")
                }
                #endif
                if ask.capture != nil {
                    SecondaryButton(title: "Remove capture", isDestructive: true) {
                        ask.removeCapture()
                    }
                    .accessibilityHint("Removes the attached capture. Nothing is sent or saved.")
                }
                if app.device.microphoneMuted && app.device.isPaired {
                    StatusBanner(presentation: MediaMemoryPresentation.privateAudioTextOnly(
                        reason: "Microphone is muted. Questions are refused before capture."))
                }
            }

            RuledSection(title: "Question") {
                TextField("What do you want to ask?", text: $ask.question, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .accessibilityLabel("Question")
                Toggle("Send this capture to the cloud for this ask only", isOn: $ask.consentGranted)
                    .font(.body)
                    .tint(AppTheme.accent)
                    .accessibilityHint("Consent applies to one send of this capture and question, and turns itself off")
                if let reason = ask.blockReason {
                    Text(reason)
                        .font(.body)
                        .foregroundStyle(AppTheme.warn)
                        .accessibilityLabel("Ask is blocked. \(reason)")
                }
                PrimaryButton(title: ask.isSending ? "Asking…" : "Ask", isEnabled: ask.canSend) {
                    Task { await ask.send() }
                }
                .accessibilityHint("Sends the question and capture only if consent is on")
            }

            if !ask.answerText.isEmpty {
                RuledSection(title: "Answer") {
                    Text(ask.answerText)
                        .font(.body)
                        .textSelection(.enabled)
                        .accessibilityLabel("Answer. \(ask.answerText)")
                    StatusBanner(presentation: MediaMemoryPresentation.privateAudioTextOnly(
                        reason: ask.audioStatus))
                    if ask.isSpeaking {
                        SecondaryButton(title: "Stop reading") {
                            ask.stopListening()
                        }
                    } else {
                        SecondaryButton(
                            title: "Listen privately", isEnabled: ask.canListen
                        ) {
                            ask.listen()
                        }
                        .accessibilityHint(
                            "Reads the answer aloud only on a verified private route. Never the phone speaker.")
                    }
                }
            }

            if !ask.message.isEmpty {
                Text(ask.message)
                    .font(.body)
                    .foregroundStyle(AppTheme.muted)
                    .accessibilityLabel(ask.message)
            }
        }
        #if canImport(PhotosUI)
        .onChange(of: pickerSelection) { _, item in
            guard let item else { return }
            Task {
                // One chosen photo only. Re-encode to JPEG (strips
                // EXIF/location) before it can attach.
                if let data = try? await item.loadTransferable(type: Data.self),
                   let jpeg = CaptureImageTranscoder.jpegData(from: data) {
                    ask.attachPhoneCapture(
                        jpegData: jpeg, source: .phoneLibraryDeliberate)
                } else {
                    ask.attachPhoneCapture(
                        jpegData: Data(), source: .phoneLibraryDeliberate)
                }
                pickerSelection = nil
            }
        }
        #endif
        #if os(iOS)
        .sheet(isPresented: $showingCamera) {
            DeliberateCameraPicker(
                onCapture: { jpeg in
                    showingCamera = false
                    ask.attachPhoneCapture(
                        jpegData: jpeg, source: .phoneCameraDeliberate)
                },
                onCancel: { showingCamera = false })
                .ignoresSafeArea()
        }
        #endif
        .onChange(of: app.device) { _, _ in
            // Disconnect or private-audio loss stops speech now.
            ask.deviceChanged()
        }
    }
}
