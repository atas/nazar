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

extension View {
    /// A sheet's help text: small, grey, and wrapped instead of cut.
    func sheetHelp() -> some View {
        font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
