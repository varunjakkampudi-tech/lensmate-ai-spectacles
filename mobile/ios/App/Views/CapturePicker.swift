import Foundation
import LensMateCore
import SwiftUI

#if canImport(PhotosUI)
import PhotosUI
#endif
#if os(iOS) && canImport(UIKit)
import UIKit
#endif
#if os(macOS) && canImport(AppKit)
import AppKit
#endif

/// Deliberate phone-photo structure for Ask.
///
/// Two explicit owner actions only: choose one photo in the system
/// picker (out of process; the app gets no library access and needs
/// no photo-library permission), or take one photo with the phone
/// camera (image only, no microphone, no video). Nothing captures in
/// the background and there is no bulk import.
///
/// Picked/taken images are re-encoded to JPEG before they can attach
/// to an ask. Re-encoding strips EXIF/location metadata and bounds
/// the format to what the broker accepts; `AskCapture` then enforces
/// JPEG magic bytes and the size cap. A phone photo is labelled as a
/// phone photo — never as a glasses capture — and attaching one does
/// not bypass pairing, physical mute, or per-send consent.
///
/// Not compiled or device-verified yet (no Swift toolchain in CI).
enum CaptureImageTranscoder {
    /// Decode and re-encode as JPEG, or nil when the bytes are not a
    /// decodable image. Original bytes are never forwarded as-is.
    static func jpegData(from data: Data) -> Data? {
        #if os(iOS) && canImport(UIKit)
        guard let image = UIImage(data: data) else { return nil }
        return image.jpegData(compressionQuality: 0.85)
        #elseif os(macOS) && canImport(AppKit)
        guard let image = NSImage(data: data),
              let tiff = image.tiffRepresentation,
              let bitmap = NSBitmapImageRep(data: tiff)
        else { return nil }
        return bitmap.representation(
            using: .jpeg, properties: [.compressionFactor: 0.85])
        #else
        return nil
        #endif
    }

    static func previewImage(from data: Data) -> Image? {
        #if os(iOS) && canImport(UIKit)
        guard let image = UIImage(data: data) else { return nil }
        return Image(uiImage: image)
        #elseif os(macOS) && canImport(AppKit)
        guard let image = NSImage(data: data) else { return nil }
        return Image(nsImage: image)
        #else
        return nil
        #endif
    }
}

#if canImport(PhotosUI)
/// Single-photo system picker button, Theme A secondary style.
struct DeliberatePhotoPickerButton: View {
    @Binding var selection: PhotosPickerItem?

    var body: some View {
        PhotosPicker(
            selection: $selection,
            maxSelectionCount: 1,
            matching: .images
        ) {
            Text("Choose one photo")
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity, minHeight: AppTheme.minimumTarget)
                .background(AppTheme.surface)
                .foregroundStyle(AppTheme.accent)
                .overlay {
                    RoundedRectangle(cornerRadius: AppTheme.cornerRadius)
                        .stroke(AppTheme.hairlineStrong, lineWidth: AppTheme.hairlineWidth)
                }
                .clipShape(RoundedRectangle(cornerRadius: AppTheme.cornerRadius))
        }
        .accessibilityLabel("Choose one photo")
        .accessibilityHint(
            "Opens the system picker. Only the one photo you choose is attached to this ask.")
    }
}
#endif

#if os(iOS) && canImport(UIKit)
/// One deliberate phone-camera photo. Image only: no video, no
/// microphone. Requires `NSCameraUsageDescription`; if the owner
/// denies camera access the picker simply cannot open and Ask stays
/// usable with a glasses capture or a chosen photo.
struct DeliberateCameraPicker: UIViewControllerRepresentable {
    /// JPEG bytes of the one photo taken, already re-encoded.
    var onCapture: (Data) -> Void
    var onCancel: () -> Void

    static var isCameraAvailable: Bool {
        UIImagePickerController.isSourceTypeAvailable(.camera)
    }

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.mediaTypes = ["public.image"]
        picker.allowsEditing = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(
        _ uiViewController: UIImagePickerController, context: Context
    ) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onCapture: onCapture, onCancel: onCancel)
    }

    final class Coordinator: NSObject, UIImagePickerControllerDelegate,
        UINavigationControllerDelegate
    {
        private let onCapture: (Data) -> Void
        private let onCancel: () -> Void

        init(onCapture: @escaping (Data) -> Void, onCancel: @escaping () -> Void) {
            self.onCapture = onCapture
            self.onCancel = onCancel
        }

        func imagePickerController(
            _ picker: UIImagePickerController,
            didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]
        ) {
            // Re-encode from the image, never forward original file
            // data, so EXIF/location metadata cannot ride along.
            if let image = info[.originalImage] as? UIImage,
               let jpeg = image.jpegData(compressionQuality: 0.85) {
                onCapture(jpeg)
            } else {
                onCancel()
            }
        }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) {
            onCancel()
        }
    }
}
#endif
