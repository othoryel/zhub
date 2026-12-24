use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Only the owner of a connection marks that connection closed. A late EOF
/// from an old stream therefore cannot disconnect a newer, healthy one.
#[derive(Default)]
pub(super) struct DaemonLinks(Mutex<Channels>);

#[derive(Default)]
struct Channels {
    generation: u64,
    rpc: Option<Arc<AtomicBool>>,
    events: Option<Arc<AtomicBool>>,
}

impl Channels {
    fn connected(&self) -> bool {
        self.rpc
            .iter()
            .chain(&self.events)
            .any(|closed| !closed.load(Ordering::Acquire))
    }
}

impl DaemonLinks {
    pub(super) fn connected(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).connected()
    }

    pub(super) fn set_rpc(&self, closed: Option<Arc<AtomicBool>>) {
        let mut channels = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !channels.connected() && closed.as_ref().is_some_and(|c| !c.load(Ordering::Acquire)) {
            channels.generation = channels.generation.saturating_add(1);
        }
        channels.rpc = closed;
    }

    pub(super) fn set_events(&self, closed: Arc<AtomicBool>) -> (bool, u64) {
        let mut channels = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let already_connected = channels.connected();
        if !already_connected && !closed.load(Ordering::Acquire) {
            channels.generation = channels.generation.saturating_add(1);
        }
        channels.events = Some(closed);
        (already_connected, channels.generation)
    }
}

/// Revisions are scoped to a daemon process. The UI must see a real
/// disconnect before accepting lower revisions from a restarted daemon.
#[derive(Default)]
pub(super) struct EventAnnouncements {
    generation: Option<u64>,
    last_remote_revision: Option<u64>,
}

impl EventAnnouncements {
    /// Returns true if both previous channels died between event-loop passes.
    pub(super) fn subscribed(&mut self, generation: u64) -> bool {
        let changed = self
            .generation
            .replace(generation)
            .is_some_and(|old| old != generation);
        if changed {
            self.last_remote_revision = None;
        }
        changed
    }

    /// Called only for a fresh RPC snapshot, never to accept an older queued event.
    pub(super) fn authoritative_snapshot(&mut self, revision: u64) -> bool {
        self.last_remote_revision
            .replace(revision)
            .is_some_and(|old| revision < old)
    }

    pub(super) fn saw_event_revision(&mut self, revision: u64) {
        self.last_remote_revision = Some(
            self.last_remote_revision
                .map_or(revision, |old| old.max(revision)),
        );
    }

    pub(super) fn should_publish_offline(&mut self, any_live: bool) -> bool {
        let publish = !any_live && self.generation.take().is_some();
        if publish {
            self.last_remote_revision = None;
        }
        publish
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn open() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    #[test]
    fn retired_rpc_eof_cannot_disconnect_replacement() {
        let links = DaemonLinks::default();
        let a = open();
        let b = open();
        links.set_rpc(Some(a.clone()));
        links.set_rpc(Some(b.clone()));
        a.store(true, Ordering::Release);
        assert!(links.connected());
        b.store(true, Ordering::Release);
        assert!(!links.connected());
    }

    #[test]
    fn daemon_restart_between_passes_is_announced_without_a_false_disconnect() {
        let mut announcements = EventAnnouncements::default();
        let links = DaemonLinks::default();
        let rpc = open();
        let events = open();
        links.set_rpc(Some(rpc.clone()));
        let (_, first) = links.set_events(events.clone());
        assert!(!announcements.subscribed(first), "initial subscription");
        events.store(true, Ordering::Release);
        assert!(
            !announcements.should_publish_offline(links.connected()),
            "RPC is still alive"
        );
        let replacement_events = open();
        let (_, same) = links.set_events(replacement_events.clone());
        assert!(
            !announcements.subscribed(same),
            "only event delivery was interrupted"
        );
        replacement_events.store(true, Ordering::Release);
        rpc.store(true, Ordering::Release);
        // A new RPC can become live before the event worker observes the gap.
        links.set_rpc(Some(open()));
        let (_, next) = links.set_events(open());
        assert!(
            announcements.subscribed(next),
            "both old channels died before the next pass"
        );
        assert!(
            announcements.should_publish_offline(false),
            "current daemon disappeared"
        );
        assert!(
            !announcements.should_publish_offline(false),
            "do not duplicate the notice"
        );
        assert!(
            !announcements.subscribed(next + 1),
            "the offline state was already announced"
        );
    }

    #[test]
    fn lower_authoritative_resubscribe_snapshot_identifies_an_overlapping_restart() {
        let mut announcements = EventAnnouncements::default();
        assert!(!announcements.subscribed(1));
        assert!(!announcements.authoritative_snapshot(40));
        announcements.saw_event_revision(50);
        announcements.saw_event_revision(47); // late old queued event cannot lower the floor
        assert!(!announcements.subscribed(1)); // old events overlapped new RPC
        assert!(announcements.authoritative_snapshot(1)); // freshly fetched from the new daemon
        assert!(!announcements.authoritative_snapshot(2));
        assert!(announcements.subscribed(2));
        assert!(!announcements.authoritative_snapshot(1)); // outage was already announced
    }

    #[test]
    fn only_a_live_channel_reports_available() {
        let links = DaemonLinks::default();
        let rpc = open();
        let old_events = open();
        let events = open();
        assert!(!links.connected());
        assert!(!links.set_events(old_events.clone()).0);
        assert!(links.set_events(events.clone()).0);
        old_events.store(true, Ordering::Release);
        assert!(links.connected());
        links.set_rpc(Some(rpc.clone()));
        events.store(true, Ordering::Release);
        assert!(links.connected());
        links.set_rpc(None);
        assert!(!links.connected());
        rpc.store(true, Ordering::Release);
        links.set_rpc(Some(rpc));
        assert!(
            !links.connected(),
            "EOF before publication does not revive a dead stream"
        );
    }
}
