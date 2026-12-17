//! Re-exports of [`smith_agent_age_ipc::stub`] with `smith-core` PIV conversion helpers.

#[cfg(test)]
use std::num::NonZeroU32;

use smith_core::card::{PivSlot as Slot, Serial};

pub(crate) use smith_agent_age_ipc::stub::{Stub, StubBinding};

use crate::piv::retired_slot_from_byte;
#[cfg(test)]
use crate::{error::AgeError, piv::retired_slot_to_byte};

/// Construct a [`Stub`] from a `smith-core` [`Serial`] and PIV [`Slot`].
///
/// # Errors
///
/// Returns [`AgeError::InvalidStub`] if `serial` exceeds `u32::MAX` or `slot`
/// is not a PIV retired slot (`0x82..=0x95`).
#[cfg(test)]
pub(crate) fn stub_from_piv(
    serial: Serial,
    slot: Slot,
    binding: StubBinding,
) -> Result<Stub, AgeError> {
    let serial_u32 = u32::try_from(serial.get())
        .map_err(|_| AgeError::InvalidStub("PIV serial exceeds 32-bit range".into()))?;
    let serial_nz = NonZeroU32::new(serial_u32)
        .ok_or_else(|| AgeError::InvalidStub("PIV serial must be non-zero".into()))?;
    let slot_byte = retired_slot_to_byte(slot).ok_or_else(|| {
        AgeError::InvalidStub(format!(
            "slot {slot:?} is not a PIV retired slot (0x82..=0x95)"
        ))
    })?;
    Stub::new(serial_nz, slot_byte, binding).map_err(AgeError::from)
}

/// Convert a [`Stub`]'s `NonZeroU32` serial into a `smith-core` [`Serial`].
#[must_use]
pub(crate) fn stub_serial(stub: &Stub) -> Serial {
    Serial::new(u128::from(stub.serial.get())).expect("NonZeroU32 serial is non-zero")
}

/// Convert a [`Stub`]'s retired slot byte (`0x82..=0x95`) into a `smith-core` [`Slot`].
#[must_use]
pub(crate) fn stub_slot(stub: &Stub) -> Slot {
    retired_slot_from_byte(stub.slot).expect("validated Stub slot is always a PIV retired slot")
}
