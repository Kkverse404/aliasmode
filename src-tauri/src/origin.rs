use tauri::WebviewWindow;

pub struct UiOrigin(pub String);

pub(crate) fn authorize(window: &WebviewWindow, state: &UiOrigin) -> Result<(), String> {
    if window.label() != "main" {
        return Err("desktop UI bridge is available only to the main window".to_owned());
    }
    let origin = window
        .url()
        .map_err(|_| "desktop UI bridge could not verify the window origin".to_owned())?
        .origin()
        .ascii_serialization();
    if origin != state.0 {
        return Err("desktop UI bridge rejected the window origin".to_owned());
    }
    Ok(())
}
