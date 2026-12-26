import SwiftUI

/// The scaffold of the window's sheets: a headline, the sheet's fields, and
/// its buttons at the bottom right.
struct SheetForm<Content: View, Footer: View>: View {
    let title: String
    let width: CGFloat
    @ViewBuilder let content: () -> Content
    @ViewBuilder let footer: () -> Footer

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            plain(title).font(.headline)
            content()
            HStack {
                Spacer()
                footer()
            }
        }
        .padding(20)
        .frame(width: width)
    }
}

/// The grid of a sheet's fields: each row a label and its field, on one
/// baseline.
struct FieldGrid<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) { content() }
    }
}

/// A sheet's default button: Return presses it, unless disabled.
struct ConfirmButton: View {
    let title: String
    let disabled: Bool
    let action: () -> Void

    init(_ title: String, disabled: Bool, action: @escaping () -> Void) {
        self.title = title
        self.disabled = disabled
        self.action = action
    }

    var body: some View {
        Button(action: action) { plain(title) }
            .keyboardShortcut(.defaultAction)
            .disabled(disabled)
    }
}

extension View {
    /// Small grey text.
    func secondaryCaption() -> some View {
        font(.caption).foregroundStyle(.secondary)
    }

    /// A sheet's help text: small, grey, and wrapped instead of cut.
    func sheetHelp() -> some View {
        secondaryCaption().fixedSize(horizontal: false, vertical: true)
    }
}

/// A toggle with its help text under it. forced shows it on and disabled,
/// whatever isOn says.
struct HelpToggle: View {
    @Binding var isOn: Bool
    let label: String
    let help: String
    var forced = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Toggle(isOn: forced ? .constant(true) : $isOn) { plain(label) }
                .disabled(forced)
            plain(help).sheetHelp()
        }
    }
}
