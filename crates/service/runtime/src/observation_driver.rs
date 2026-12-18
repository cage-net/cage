//! Runtime driver for observation sampling, decoupled from database threads so the core neither spawns threads nor touches disk.
use observation::Observer;
use std::{
    sync::{Arc, mpsc},
    thread::JoinHandle,
    time::Duration,
};

enum Command {
    Flush(mpsc::SyncSender<()>),
    Stop(mpsc::SyncSender<()>),
}
#[derive(Clone)]
pub(crate) struct Handle(mpsc::Sender<Command>);
impl Handle {
    pub fn flush(&self) -> Result<(), String> {
        self.send(false)
    }
    pub fn stop(&self) -> Result<(), String> {
        self.send(true)
    }
    fn send(&self, stop: bool) -> Result<(), String> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.0
            .send(if stop {
                Command::Stop(sender)
            } else {
                Command::Flush(sender)
            })
            .map_err(|_| "Observation sampler has stopped".to_owned())?;
        receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "Observation sampler timed out".to_owned())
    }
}
pub(crate) struct Driver {
    pub handle: Handle,
    worker: Option<JoinHandle<()>>,
}
impl Driver {
    pub fn start(observer: Arc<Observer>) -> Self {
        let (sender, receiver) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("cage-observation".into())
            .spawn(move || {
                loop {
                    match receiver.recv_timeout(Duration::from_millis(200)) {
                        Ok(Command::Flush(reply)) => {
                            observer.flush();
                            let _ = reply.send(());
                        }
                        Ok(Command::Stop(reply)) => {
                            observer.flush();
                            let _ = reply.send(());
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            observer.tick();
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("Failed to start observation sampler thread");
        Self {
            handle: Handle(sender),
            worker: Some(worker),
        }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.handle.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    #[test]
    fn sampling_advances_without_a_storage_worker() {
        let source = Observer::new("no-storage".into());
        let subscription = source.subscribe(8);
        let identity = observation::QualityIdentity {
            id: "a".into(),
            revision: "v1".into(),
            name: "a".into(),
            protocol: "socks5".into(),
            core_version: "test".into(),
        };
        let tracker = source
            .collector()
            .register(identity.clone(), "TCP")
            .unwrap();
        tracker.upload(4096);
        let driver = Driver::start(source.clone());
        let deadline = Instant::now() + Duration::from_secs(3);
        let batch = loop {
            if let Some(batch) = subscription.peek() {
                break batch;
            }
            assert!(Instant::now() < deadline, "sampling should continue even without storage subscribers");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(batch.samples[0].1.upload_bytes, 4096);
        assert!(
            source
                .registry()
                .node(&identity)
                .snapshot(observation::bandwidth::now())
                .upload_speed
                > 0
        );
        assert_eq!(source.collector().live()[0].active, 1);
        driver.handle.stop().unwrap();
    }
}
