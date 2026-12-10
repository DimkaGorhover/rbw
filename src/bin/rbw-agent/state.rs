pub struct State {
    pub priv_key: Option<rbw::locked::Keys>,
    pub org_keys:
        Option<std::collections::HashMap<String, rbw::locked::Keys>>,
    pub timeout: crate::timeout::Timeout,
    pub timeout_duration: std::time::Duration,
    pub sync_timeout: crate::timeout::Timeout,
    pub sync_timeout_duration: std::time::Duration,
    pub notifications_handler: crate::notifications::Handler,
    pub reprompt: crate::reprompt::Reprompt,
    pub master_password_reprompt_initialized: bool,
    // when a sync to fill the reprompt set last failed, so decrypts back off
    // instead of each waiting on an unreachable server
    pub reprompt_sync_failed_at: Option<std::time::Instant>,
    // the master password was typed on the fail-closed path since the last
    // unlock; only consulted while the reprompt set is unfilled
    pub reprompt_fallback_ok: bool,

    // this is stored here specifically for the use of the ssh agent, because
    // requests made to the ssh agent don't include an environment, and so we
    // can't properly initialize the pinentry process. we work around this by
    // just reusing the last environment we saw being sent to the main agent
    // (there should be at least one in most cases because you need to start
    // the rbw agent in order to make it start serving on the ssh agent
    // socket, and that initial request should come with an environment).
    //
    // we should not use this for any requests on the main agent, those
    // should all send their own environment over.
    pub last_environment: rbw::protocol::Environment,

    #[cfg(feature = "clipboard")]
    pub clipboard: Option<arboard::Clipboard>,
    // what we last copied, so Quit can clear it
    #[cfg(feature = "clipboard")]
    pub clipboard_text: Option<zeroize::Zeroizing<String>>,
}

impl State {
    // a complete State for tests; must run inside a tokio runtime
    #[cfg(test)]
    pub fn for_test(
        timeout_duration: std::time::Duration,
    ) -> (Self, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let (timeout, timer_r) = crate::timeout::Timeout::new();
        let (sync_timeout, _sync_timer_r) = crate::timeout::Timeout::new();
        let state = Self {
            priv_key: None,
            org_keys: None,
            timeout,
            timeout_duration,
            sync_timeout,
            sync_timeout_duration: std::time::Duration::ZERO,
            notifications_handler: crate::notifications::Handler::new(),
            reprompt: crate::reprompt::Reprompt::default(),
            master_password_reprompt_initialized: false,
            reprompt_sync_failed_at: None,
            reprompt_fallback_ok: false,
            last_environment: rbw::protocol::Environment::from_process(None),
            #[cfg(feature = "clipboard")]
            clipboard: None,
            #[cfg(feature = "clipboard")]
            clipboard_text: None,
        };
        (state, timer_r)
    }

    pub fn key(&self, org_id: Option<&str>) -> Option<&rbw::locked::Keys> {
        org_id.map_or(self.priv_key.as_ref(), |id| {
            self.org_keys.as_ref().and_then(|h| h.get(id))
        })
    }

    pub fn needs_unlock(&self) -> bool {
        self.priv_key.is_none() || self.org_keys.is_none()
    }

    pub fn set_timeout(&self) {
        self.timeout.set(self.timeout_duration);
    }

    pub fn clear(&mut self) {
        self.priv_key = None;
        self.org_keys = None;
        self.reprompt_fallback_ok = false;
        self.reprompt.clear_grace();
        self.timeout.clear();
    }

    pub fn set_sync_timeout(&self) {
        // 0 means "no automatic sync"; a zero timer would fire at once
        if !self.sync_timeout_duration.is_zero() {
            self.sync_timeout.set(self.sync_timeout_duration);
        }
    }

    // the way we structure the client/agent split in rbw makes the master
    // password reprompt feature a bit complicated to implement - it would be
    // a lot easier to just have the client do the prompting, but that would
    // leave it open to someone reading the cipherstring from the local
    // database and passing it to the agent directly, bypassing the client.
    // the agent is the thing that holds the unlocked secrets, so it also
    // needs to be the thing guarding access to master password reprompt
    // entries. we only pass individual cipherstrings to the agent though, so
    // the agent needs to be able to recognize the cipherstrings that need
    // reprompting, without the additional context of the entry they came
    // from. in addition, because the reprompt state is stored in the sync db
    // in plaintext, we can't just read it from the db directly, because
    // someone could just edit the file on disk before making the request.
    //
    // therefore, the solution we choose here is to keep an in-memory set of
    // cipherstrings that we know correspond to entries with master password
    // reprompt enabled. this set is only ever filled from a sync the agent
    // itself does, never from the on-disk db, so it can't be bypassed by
    // editing that file. until a sync succeeds, the first decrypt after each
    // unlock asks for the master password (fail closed).
    // if the agent gets a request for any of those cipherstrings that it saw
    // marked as master password reprompt during the most recent sync, it
    // forces a reprompt, unless that entry was authorised within the last
    // `crate::reprompt::GRACE`.
    pub fn set_master_password_reprompt(
        &mut self,
        entries: &[rbw::db::Entry],
    ) {
        self.reprompt.fill(entries);
        self.master_password_reprompt_initialized = true;
    }

    pub fn master_password_reprompt_initialized(&self) -> bool {
        self.master_password_reprompt_initialized
    }

    pub fn last_environment(&self) -> &rbw::protocol::Environment {
        &self.last_environment
    }

    pub fn set_last_environment(
        &mut self,
        environment: rbw::protocol::Environment,
    ) {
        self.last_environment = environment;
    }
}
