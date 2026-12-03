//! 跨线程事件发送安全封装（BUG-002 修复）。**桌面 app 专属**——core 不感知 Tauri，
//! 事件出口经 `crate::services::EventSink` 抽象注入，本模块即桌面适配器。
//! wry(WebView2) 的 eval/ExecuteScript 在非 UI 线程调用会被 COM 封送回 UI 线程并阻塞
//! 等待其泵消息；若此刻 UI 线程正内联执行同步命令（WebView2 IPC 回调即 UI 线程），
//! 双方互等即永久死锁（应用未响应、零 CPU）。实测触发：上传完成后 risk-scan-done
//! 后台 emit 与前端随即发起的 get_file_list/get_log 同步命令并发碰撞。
//! 统一经 run_on_main_thread 投递事件循环、在 UI 线程内 emit（与同步命令应答同一路径）。

use tauri::{AppHandle, Emitter};

/// 后台线程安全 emit：投递到主线程执行，调用方不等待
pub fn emit_safe(app: &AppHandle, event: &str, payload: serde_json::Value) {
    let app2 = app.clone();
    let event = event.to_string();
    let _ = app.run_on_main_thread(move || {
        let _ = app2.emit(&event, payload);
    });
}

/// 桌面适配器：由 AppHandle 构造 core 侧 EventSink（app 层调用 core 服务时传入）
pub fn sink(app: &AppHandle) -> crate::services::EventSink {
    let app2 = app.clone();
    std::sync::Arc::new(move |event: &str, payload: serde_json::Value| {
        emit_safe(&app2, event, payload);
    })
}
