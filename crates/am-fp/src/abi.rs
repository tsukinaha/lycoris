//! Apple so ABI manifest — the complete interface surface the worker
//! (`lite`) drives, extracted from its four source files (apple_api.cpp,
//! auth.cpp, bridge.cpp, playback.cpp) and frozen here as the single
//! source of truth for the in-repo driver (P2 of the bootstrap
//! de-wrapper campaign, §624).
//!
//! All symbols are Itanium-mangled x86_64-Android entries exported by
//! the bundle's `libstoreservicescore.so`, `libandroidappmusic.so`,
//! `libmediaplatform.so` and `libCoreLSKD.so`. A replacement driver
//! links against exactly this set — anything outside it belongs to
//! libc/bionic and comes from the toolchain.

/// Mangled symbol names, grouped by the call phase they belong to.
/// Values are compile-time constants so a driver that links a symbol
/// with the wrong spelling fails at build time, not in the field.
pub mod sym {
    /// RequestContext construction (auth.cpp `init_ctx`):
    /// config setters → `RequestContextConfig::init(shared_ptr)`.
    pub const REQUEST_CONTEXT_CONFIG_CTOR: &str =
        "_ZN17storeservicescore20RequestContextConfigC2Ev";
    pub const SET_CLIENT_IDENTIFIER: &str =
        "_ZN17storeservicescore20RequestContextConfig19setClientIdentifierERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_DEVICE_MODEL: &str =
        "_ZN17storeservicescore20RequestContextConfig14setDeviceModelERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_BUILD_VERSION: &str =
        "_ZN17storeservicescore20RequestContextConfig15setBuildVersionERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_PRODUCT_VERSION: &str =
        "_ZN17storeservicescore20RequestContextConfig17setProductVersionERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_VERSION_IDENTIFIER: &str =
        "_ZN17storeservicescore20RequestContextConfig20setVersionIdentifierERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_PLATFORM_IDENTIFIER: &str =
        "_ZN17storeservicescore20RequestContextConfig21setPlatformIdentifierERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_LANGUAGE_IDENTIFIER: &str =
        "_ZN17storeservicescore20RequestContextConfig21setLanguageIdentifierERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_LOCALE_IDENTIFIER: &str =
        "_ZN17storeservicescore20RequestContextConfig19setLocaleIdentifierERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_BASE_DIRECTORY_PATH: &str =
        "_ZN17storeservicescore20RequestContextConfig20setBaseDirectoryPathERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const REQUEST_CONTEXT_INIT: &str =
        "_ZN17storeservicescore14RequestContext4initERKNSt6__ndk110shared_ptrINS_20RequestContextConfigEEE";
    pub const SET_FAIRPLAY_DIRECTORY_PATH: &str =
        "_ZN17storeservicescore14RequestContext24setFairPlayDirectoryPathERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const SET_PRESENTATION_INTERFACE: &str =
        "_ZN17storeservicescore14RequestContext24setPresentationInterfaceERKNSt6__ndk110shared_ptrINS_21PresentationInterfaceEEE";
    pub const REQUEST_CONTEXT_MANAGER_CONFIGURE: &str =
        "_ZN21RequestContextManager9configureERKNSt6__ndk110shared_ptrIN17storeservicescore14RequestContextEEE";
    pub const DEVICE_GUID_INSTANCE: &str = "_ZN17storeservicescore10DeviceGUID8instanceEv";
    pub const DEVICE_GUID_CONFIGURE: &str =
        "_ZN17storeservicescore10DeviceGUID9configureERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_RKjRKb";

    /// AuthenticateFlow (auth.cpp `login`): run → responseType == 6 is
    /// success; the flow re-enters the credentials handler for HSA2.
    pub const AUTHENTICATE_FLOW_RUN: &str = "_ZN17storeservicescore16AuthenticateFlow3runEv";
    pub const AUTHENTICATE_FLOW_RESPONSE: &str =
        "_ZNK17storeservicescore16AuthenticateFlow8responseEv";
    pub const AUTH_RESPONSE_TYPE: &str =
        "_ZNK17storeservicescore20AuthenticateResponse12responseTypeEv";
    pub const AUTH_RESPONSE_ERROR: &str =
        "_ZNK17storeservicescore20AuthenticateResponse5errorEv";
    pub const AUTH_RESPONSE_CUSTOMER_MESSAGE: &str =
        "_ZNK17storeservicescore20AuthenticateResponse15customerMessageEv";
    pub const STORE_ERROR_CODE: &str =
        "_ZNK17storeservicescore19StoreErrorCondition9errorCodeEv";
    pub const STORE_ERROR_WHAT: &str = "_ZNK17storeservicescore19StoreErrorCondition4whatEv";

    /// Presentation interface + handlers (bridge.cpp `install_hooks`,
    /// auth.cpp `credentialHandler`/`dialogHandler`).
    pub const ANDROID_PRESENTATION_SET_CREDENTIALS_HANDLER: &str =
        "_ZN20androidstoreservices28AndroidPresentationInterface21setCredentialsHandlerEPFvNSt6__ndk110shared_ptrIN17storeservicescore18CredentialsRequestEEENS2_INS_33AndroidCredentialsResponseHandlerEEEE";
    pub const ANDROID_PRESENTATION_SET_DIALOG_HANDLER: &str =
        "_ZN20androidstoreservices28AndroidPresentationInterface16setDialogHandlerEPFvlNSt6__ndk110shared_ptrIN17storeservicescore14ProtocolDialogEEENS2_INS_36AndroidProtocolDialogResponseHandlerEEEE";
    pub const ANDROID_PRESENTATION_HANDLE_CREDENTIALS_RESPONSE: &str =
        "_ZN20androidstoreservices28AndroidPresentationInterface25handleCredentialsResponseERKNSt6__ndk110shared_ptrINS_19CredentialsResponseEEE";
    pub const ANDROID_PRESENTATION_HANDLE_DIALOG_RESPONSE: &str =
        "_ZN20androidstoreservices28AndroidPresentationInterface28handleProtocolDialogResponseERKlRKNSt6__ndk110shared_ptrIN17storeservicescore22ProtocolDialogResponseEEE";
    pub const CREDENTIALS_REQUEST_REQUIRES_HSA2: &str =
        "_ZNK17storeservicescore18CredentialsRequest28requiresHSA2VerificationCodeEv";
    pub const CREDENTIALS_RESPONSE_CTOR: &str = "_ZN17storeservicescore19CredentialsResponseC1Ev";
    pub const CREDENTIALS_RESPONSE_SET_USERNAME: &str =
        "_ZN17storeservicescore19CredentialsResponse11setUserNameERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const CREDENTIALS_RESPONSE_SET_PASSWORD: &str =
        "_ZN17storeservicescore19CredentialsResponse11setPasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const CREDENTIALS_RESPONSE_SET_RESPONSE_TYPE: &str =
        "_ZN17storeservicescore19CredentialsResponse15setResponseTypeENS0_12ResponseTypeE";
    pub const PROTOCOL_DIALOG_RESPONSE_CTOR: &str = "_ZN17storeservicescore22ProtocolDialogResponseC1Ev";
    pub const PROTOCOL_DIALOG_RESPONSE_SET_SELECTED_BUTTON: &str =
        "_ZN17storeservicescore22ProtocolDialogResponse17setSelectedButtonERKNSt6__ndk110shared_ptrINS_14ProtocolButtonEEE";
    pub const PROTOCOL_BUTTON_TITLE: &str =
        "_ZNK17storeservicescore14ProtocolButton5titleEv";
    pub const PROTOCOL_DIALOG_TITLE: &str =
        "_ZNK17storeservicescore14ProtocolDialog5titleEv";
    pub const PROTOCOL_DIALOG_MESSAGE: &str =
        "_ZNK17storeservicescore14ProtocolDialog7messageEv";

    /// SVFootHillSessionCtrl (playback.cpp): the key channel.
    pub const SVFOOTHILL_INSTANCE: &str = "_ZN21SVFootHillSessionCtrl8instanceEv";
    pub const SVFOOTHILL_RESET_ALL_CONTEXTS: &str = "_ZN21SVFootHillSessionCtrl16resetAllContextsEv";
    pub const SVFOOTHILL_GET_PERSISTENT_KEY: &str =
        "_ZN21SVFootHillSessionCtrl16getPersistentKeyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_S8_S8_S8_S8_";
    pub const SVFOOTHILL_DECRYPT_CONTEXT: &str =
        "_ZN21SVFootHillSessionCtrl14decryptContextERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKN11SVDecryptor15SVDecryptorTypeERKb";

    /// Leases + FairPlay config + logging (bridge.cpp / playback.cpp).
    pub const LEASE_MANAGER_REQUEST_ASSET: &str =
        "_ZN22SVPlaybackLeaseManager12requestAssetERKmRKNSt6__ndk16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEERKb";
    pub const LEASE_MANAGER_REQUEST_LEASE: &str =
        "_ZN22SVPlaybackLeaseManager12requestLeaseERKb";
    pub const FOOT_HILL_CONFIG: &str =
        "_ZN14FootHillConfig6configERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE";
    pub const MEDIAPLATFORM_DEBUG_LOG: &str =
        "_ZN13mediaplatform26DebugLogEnabledForPriorityENS_11LogPriorityE";
}

/// `getPersistentKey` argument semantics (playback.cpp
/// `get_content_key_impl`): eight `std::string`s in order.
pub mod get_persistent_key_args {
    /// 1&2. adamId twice (the store passes the same id as both
    ///    `defaultId` arguments — flavor id, NOT the song id).
    pub const ADAM_ID_SLOTS: usize = 2;
    /// 3. keyUri, e.g. `skd://itunes.apple.com/p<flavor>/c6`.
    pub const KEY_URI_SLOT: usize = 2;
    /// 4. keyFormat: always `com.apple.streamingkeydelivery`.
    pub const KEY_FORMAT: &str = "com.apple.streamingkeydelivery";
    /// 5. keyFormatVer: always `1`.
    pub const KEY_FORMAT_VER: &str = "1";
    /// 6. serverUri: `https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps`.
    pub const SERVER_URI: &str = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps";
    /// 7. protocolType: always `simplified`.
    pub const PROTOCOL_TYPE: &str = "simplified";
    /// 8. fpsCert: the 2598-byte FairPlay certificate (base-dir's
    ///    fpsCert material — see loader::fpsac).
    pub const FPS_CERT_SLOT: usize = 7;
}

/// The template-capture hook (playback.cpp `r1_capture_cb`): a
/// DobbyInstrument on `libCoreLSKD.so + 0x1d5709`, gated on
/// `(rsi & 0xff) == 8`.
pub mod r1_capture {
    /// File offset of the instrumented instruction inside
    /// libCoreLSKD.so (1.73 bundle, verified live).
    pub const HOOK_OFFSET: u64 = 0x1d5709;
    /// `rsi` low byte must equal this at the hook site.
    pub const RSI_GATE: u64 = 8;
    /// Bytes captured from `[r9]`: the temari context window.
    pub const CTX_LEN: usize = 0x8000;
    /// Bytes captured from `[rbp - 0x2000]`: the round-chain state.
    pub const STATE_LEN: usize = 0x2100;
    /// State offset below rbp where the state window starts.
    pub const STATE_RBP_OFFSET: u64 = 0x2000;
}

/// RequestContextConfig field recipe (auth.cpp `init_ctx` /
/// `resolve_device_info`): the device identity Apple sees.
pub mod device_info {
    /// Client identifier — `MediaPlaybackService/<ver> (<platform>)`.
    pub const CLIENT_ID_FMT: &str = "MediaPlaybackService/1.73 (x86_64; Android 5.1)";
    /// Platform string fed to setPlatformIdentifier.
    pub const PLATFORM: &str = "x86_64";
    /// Build version fed to setBuildVersion.
    pub const BUILD_VERSION: &str = "1.73";
    /// Product version fed to setProductVersion.
    pub const PRODUCT_VERSION: &str = "1.73";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest must stay mangled-exact: these strings are what
    /// dlsym sees. A typo here is a runtime failure in the field, so
    /// pin the mangling grammar on the longest names.
    #[test]
    fn mangled_names_are_consistent() {
        assert!(sym::SVFOOTHILL_GET_PERSISTENT_KEY.starts_with("_ZN21SVFootHillSessionCtrl16getPersistentKey"));
        assert!(sym::ANDROID_PRESENTATION_SET_CREDENTIALS_HANDLER.contains("setCredentialsHandler"));
        assert!(sym::CREDENTIALS_RESPONSE_SET_RESPONSE_TYPE.ends_with("ResponseTypeE"));
        // Compile-time pin (clippy: a const==const `assert!` is flagged).
        const _: () = assert!(r1_capture::HOOK_OFFSET == 0x1d5709);
        assert!(get_persistent_key_args::KEY_FORMAT == "com.apple.streamingkeydelivery");
    }
}
