// Shared by the build scripts of the shipped programs: embeds the DiskSaver icon and the version
// details that Windows shows in Explorer, Task Manager, and the administrator prompt.

fn embed_windows_resource(description: &str, file_name: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/disksaver.ico");
    println!("cargo:rerun-if-changed=../../assets/windows_resource.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    winresource::WindowsResource::new()
        .set_icon("../../assets/disksaver.ico")
        .set("ProductName", "DiskSaver")
        .set("FileDescription", description)
        .set("OriginalFilename", file_name)
        .set("LegalCopyright", "Copyright (c) Elnur Mammadov")
        .compile()
        .expect("failed to embed the Windows icon and version details (needs the Windows SDK)");
}
