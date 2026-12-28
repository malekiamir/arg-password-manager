//! Account deletion (06 section 3.17; DESIGN section 4.8) for a personal account, on an active
//! device R with a fresh password. Steps 2 and 3 have nothing to do in M2: no recovery or
//! emergency designations exist, and the account belongs to no organization. The caller wipes R
//! afterwards (step 6).

use arg_proto::auth::StepUpOperation;
use arg_proto::logs::RemoveDeviceReason;
use arg_proto::transport::ErrorCode;
use arg_proto::types::Id;

use crate::transport::Api;
use crate::{Config, Error, Unlocked, devlist, generation, revoke};

/// The step-up route (DESIGN section 6).
const PATH: &str = "/v1/account/delete";

/// Steps 4 and 5: removes every other device of the account, with no rotation, then submits
/// step-up `0x0006`. A device that joins meanwhile is removed too, and the deletion retried.
pub(crate) fn delete(cfg: &Config, api: &Api<'_>, u: &mut Unlocked, pw: &str) -> Result<(), Error> {
    if u.session.is_offline() {
        return Err(Error::Unreachable);
    }
    let user = u.profile.user_id;
    let me = u.profile.device_id;
    let (mut full, input) = generation::fresh_login(cfg, api, u, pw)?;
    drop(input);
    let result = (|| {
        for _ in 0..revoke::ATTEMPTS {
            devlist::advance(api, u)?;
            let others: Vec<Id> = u
                .list
                .active_devices()
                .map(|d| d.record.device_id)
                .filter(|d| *d != me)
                .collect();
            for t in &others {
                // Retired: no one else used it; the removed device wipes on verifying.
                revoke::append_removal(api, u, t, RemoveDeviceReason::Retired)?;
            }
            match full.step_up(
                api,
                cfg,
                &u.device,
                &user,
                StepUpOperation::DeleteAccount,
                PATH,
                Vec::new(),
            ) {
                Ok(_) => return Ok(()),
                Err(Error::Server(ErrorCode::Conflict)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::Conflict)
    })();
    // On success the server ended every session, this one included.
    if result.is_err() {
        full.end(api);
    }
    result
}
