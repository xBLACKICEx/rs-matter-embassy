use core::cell::{Cell, RefCell};

use esp_radio::wifi::scan::ScanConfig;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{AuthenticationMethod, Config, WifiController, WifiError};

use crate::matter::dm::clusters::net_comm::{
    NetCtl, NetCtlError, NetworkScanInfo, NetworkType, WiFiBandEnum, WiFiSecurityBitmap,
    WirelessCreds,
};
use crate::matter::dm::clusters::wifi_diag::{
    SecurityTypeEnum, WiFiVersionEnum, WifiDiag, WirelessDiag,
};
use crate::matter::dm::networks::NetChangeNotif;
use crate::matter::error::{Error, ErrorCode};
use crate::matter::tlv::Nullable;
use crate::matter::utils::sync::blocking::Mutex;
use crate::matter::utils::sync::{DynBase, IfMutex};

/// An adaptor from the `esp-wifi` Wifi controller API to the `rs-matter` Wifi controller API
pub struct EspWifiController<'a> {
    ctl: IfMutex<WifiController<'a>>,
    connected: Mutex<Cell<bool>>,
    ssid: Mutex<RefCell<heapless::Vec<u8, 32>>>,
}

impl<'a> EspWifiController<'a> {
    /// Create a new instance of the `Esp32Controller` type.
    ///
    /// # Arguments
    /// - `controller` - The `esp-wifi` Wifi controller instance.
    pub const fn new(controller: WifiController<'a>) -> Self {
        Self {
            ctl: IfMutex::new(controller),
            connected: Mutex::new(Cell::new(false)),
            ssid: Mutex::new(RefCell::new(heapless::Vec::new())),
        }
    }
}

impl NetCtl for EspWifiController<'_> {
    fn net_type(&self) -> NetworkType {
        NetworkType::Wifi
    }

    async fn scan<F>(&self, network: Option<&[u8]>, mut f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&NetworkScanInfo) -> Result<(), Error>,
    {
        info!("Wifi scan request");

        let mut ctl = self.ctl.lock().await;

        // `WifiController::is_started()` was removed in newer `esp-radio` revisions.
        // Configuring station mode here is sufficient for scan flow across both APIs.
        ctl.set_config(&Config::Station(StationConfig::default()))
            .map_err(to_ctl_err)?;
        info!("Wifi configuration updated for scanning");

        let mut scan_config = ScanConfig::default();
        if let Some(network) = network {
            scan_config = scan_config.with_ssid(core::str::from_utf8(network).unwrap_or("???"));
        }

        let aps = ctl.scan_async(&scan_config).await.map_err(to_err)?;

        info!("Wifi scan complete, reporting {} results", aps.len());

        for ap in aps {
            f(&NetworkScanInfo::Wifi {
                ssid: ap.ssid.as_str().as_bytes(),
                bssid: &ap.bssid,
                channel: ap.channel as _,
                rssi: ap.signal_strength,
                band: WiFiBandEnum::V2G4, // TODO: Once c5 is out we can no longer hard-code this
                security: match ap.auth_method {
                    Some(AuthenticationMethod::None) => WiFiSecurityBitmap::UNENCRYPTED,
                    Some(AuthenticationMethod::Wep) => WiFiSecurityBitmap::WEP,
                    Some(AuthenticationMethod::Wpa) => WiFiSecurityBitmap::WPA_PERSONAL,
                    Some(AuthenticationMethod::Wpa2Personal) => WiFiSecurityBitmap::WPA_2_PERSONAL,
                    Some(AuthenticationMethod::WpaWpa2Personal) => {
                        WiFiSecurityBitmap::WPA_PERSONAL | WiFiSecurityBitmap::WPA_2_PERSONAL
                    }
                    Some(AuthenticationMethod::Wpa2Wpa3Personal) => {
                        WiFiSecurityBitmap::WPA_2_PERSONAL | WiFiSecurityBitmap::WPA_3_PERSONAL
                    }
                    Some(AuthenticationMethod::Wpa2Enterprise) => {
                        WiFiSecurityBitmap::WPA_2_PERSONAL
                    }
                    _ => WiFiSecurityBitmap::WPA_2_PERSONAL, // Best guess
                },
            })?;
        }

        info!("Wifi scan complete");

        Ok(())
    }

    async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        let WirelessCreds::Wifi { ssid, pass } = creds else {
            return Err(NetCtlError::Other(ErrorCode::InvalidAction.into()));
        };

        let mut ctl = self.ctl.lock().await;

        let ssid = core::str::from_utf8(ssid).unwrap_or("???");
        let pass = core::str::from_utf8(pass).unwrap_or("???");

        info!("Wifi connect request for SSID {}", ssid);

        let already_connected = self.connected.lock(|connected| connected.get());
        let same_ssid = self
            .ssid
            .lock(|cached| cached.borrow().as_slice() == ssid.as_bytes());

        if already_connected && same_ssid {
            info!(
                "Wifi already connected to SSID {}, skipping reconnect",
                ssid
            );
            return Ok(());
        }

        if ctl.is_connected() {
            match ctl.ap_info() {
                Ok(ap) if ap.ssid.as_str() == ssid => {
                    info!(
                        "Wifi already connected to SSID {}, skipping reconnect",
                        ssid
                    );
                    self.connected.lock(|connected| connected.set(true));
                    self.ssid.lock(|cached| {
                        let mut cached = cached.borrow_mut();
                        cached.clear();
                        unwrap!(cached.extend_from_slice(ssid.as_bytes()));
                    });

                    return Ok(());
                }
                Ok(ap) => {
                    info!(
                        "Wifi already connected to SSID {}, switching to {}",
                        ap.ssid.as_str(),
                        ssid
                    );
                }
                Err(err) => {
                    warn!(
                        "Wifi reports connected but AP info is unavailable: {:?}",
                        err
                    );
                }
            }
        }

        ctl.set_config(&Config::Station(
            StationConfig::default()
                .with_ssid(ssid)
                // Many home routers still advertise WPA/WPA2 mixed mode during
                // commissioning, so avoid rejecting the AP on the auth threshold.
                .with_auth_method(AuthenticationMethod::WpaWpa2Personal)
                .with_password(unwrap!(pass.try_into())),
        ))
        .map_err(to_ctl_err)?;
        info!("Wifi configuration updated");

        ctl.connect_async().await.map_err(to_ctl_err)?;

        self.connected.lock(|connected| {
            info!("Wifi state updated: {} -> {}", connected.get(), true);
            connected.set(true);
        });
        self.ssid.lock(|cached| {
            let mut cached = cached.borrow_mut();
            cached.clear();
            unwrap!(cached.extend_from_slice(ssid.as_bytes()));
        });

        info!("Wifi connected");

        Ok(())
    }
}

impl NetChangeNotif for EspWifiController<'_> {
    async fn wait_changed(&self) {
        let fetch_connected = || async {
            let ctl = self.ctl.lock().await;

            let new_connected = ctl.is_connected();
            self.connected.lock(|connected| {
                if connected.get() != new_connected {
                    warn!(
                        "Wifi state changed: {} -> {}",
                        connected.get(),
                        new_connected
                    );

                    connected.set(new_connected);
                    if !new_connected {
                        self.ssid.lock(|cached| cached.borrow_mut().clear());
                    }
                    true
                } else {
                    false
                }
            })
        };

        loop {
            if fetch_connected().await {
                return;
            }

            embassy_time::Timer::after(embassy_time::Duration::from_secs(2)).await;
        }

        // Code below is commented out because it is a bit complex to wait on events in the first place and at the
        // same time - allow `connect` and `scan` to be called in parallel
        // TODO: Fix in future by allowing `scan` and `connect` to signal `wait_changed` when they need to get hold of
        // the ctl, as well as when they are done holding on the ctl

        // {
        //     let mut ctl = self.ctl.lock().await;
        //     ctl.wait_for_all_events(enumset::EnumSet::all(), true).await;
        // }
    }
}

impl DynBase for EspWifiController<'_> {}

impl WirelessDiag for EspWifiController<'_> {
    fn connected(&self) -> Result<bool, Error> {
        Ok(self.connected.lock(|connected| connected.get()))
    }
}

impl WifiDiag for EspWifiController<'_> {
    fn bssid(&self, f: &mut dyn FnMut(Option<&[u8]>) -> Result<(), Error>) -> Result<(), Error> {
        // TODO: How to get the BSSID?
        // let ctl = unwrap!(self.ctl.try_lock());

        // let connected = ctl.is_connected().unwrap_or(false);
        // if connected {
        //     let conf = ctl.configuration().map_err(to_err)?;

        //     match conf {
        //         Configuration::Client(ClientConfiguration { bssid, .. })
        //         | Configuration::Mixed(ClientConfiguration { bssid, .. }, _) => {
        //             f(bssid.as_ref().map(|bssid| bssid.as_slice()))
        //         }
        //         _ => f(None),
        //     }
        // } else {
        f(None)
        // }
    }

    fn security_type(&self) -> Result<Nullable<SecurityTypeEnum>, Error> {
        Ok(Nullable::none())
    }

    fn wi_fi_version(&self) -> Result<Nullable<WiFiVersionEnum>, Error> {
        Ok(Nullable::none())
    }

    fn channel_number(&self) -> Result<Nullable<u16>, Error> {
        Ok(Nullable::none())
    }

    fn rssi(&self) -> Result<Nullable<i8>, Error> {
        Ok(Nullable::none())
    }
}

fn to_ctl_err(e: WifiError) -> NetCtlError {
    match e {
        WifiError::Disconnected(info) => {
            error!(
                "Wifi disconnected from SSID {}: reason={:?}, rssi={}",
                info.ssid.as_str(),
                info.reason,
                info.rssi
            );
        }
        other => error!("Wifi error: {:?}", other),
    }

    match e {
        WifiError::NotConnected => NetCtlError::OtherConnectionFailure,
        WifiError::Disconnected(_) => NetCtlError::OtherConnectionFailure,
        WifiError::Unsupported => NetCtlError::UnsupportedSecurity,
        _ => NetCtlError::Other(ErrorCode::NoNetworkInterface.into()),
    }
}

fn to_err(e: WifiError) -> Error {
    match e {
        WifiError::Disconnected(info) => {
            error!(
                "Wifi disconnected from SSID {}: reason={:?}, rssi={}",
                info.ssid.as_str(),
                info.reason,
                info.rssi
            );
        }
        other => error!("Wifi error: {:?}", other),
    }
    ErrorCode::NoNetworkInterface.into()
}
