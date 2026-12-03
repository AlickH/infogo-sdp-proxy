// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FlameShared",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
        .tvOS(.v18),
    ],
    products: [
        .library(
            name: "FlameShared",
            type: .static,
            targets: ["FlameShared"]
        ),
    ],
    targets: [
        .target(
            name: "FlameShared",
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
    ]
)
