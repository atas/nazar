import SwiftUI

struct Banner<Content: View>: View {
    let color: Color
    @ViewBuilder let content: () -> Content
    var body: some View {
        HStack { content(); Spacer() }
            .padding(8)
            .background(color.opacity(0.15))
    }
}

/// A banner with a bold title over its rows.
struct TitledBanner<Rows: View>: View {
    let color: Color
    let title: String
    @ViewBuilder let rows: () -> Rows

    var body: some View {
        Banner(color: color) {
            VStack(alignment: .leading, spacing: 4) {
                plain(title).bold()
                rows()
            }
        }
    }
}
