mod collector;
mod db;
mod export;
mod handler;
mod model;
mod oui;
mod services;
mod view;

pub(crate) use handler::*;
pub(crate) use limen_sdk_rust::ui::{
    button, checkbox, label, menu_item, notice, row, select, separator, step, submenu, table, text,
    window, window_modal_sized, MenuItem,
};
pub(crate) use limen_sdk_rust::{json, rpc, Catalog, Handler, Host, RpcError, Value};
use limen_sdk_rust::export_module;

pub(crate) const CAP: &str = "network.map";

pub(crate) fn catalog() -> &'static Catalog {
    static C: std::sync::OnceLock<Catalog> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        Catalog::new(&[
            ("en", include_str!("../locales/en.toml")),
            ("uk", include_str!("../locales/uk.toml")),
        ])
    })
}

export_module!(NetMapper);
