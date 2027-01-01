//! Client admission and dispatch for the Unix socket server.

use super::*;

#[cfg(unix)]
struct ClientGuard {
    server: Arc<Server>,
    active_clients: Arc<AtomicUsize>,
    conn_id: u64,
}

#[cfg(unix)]
impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.server.cancel_connection(self.conn_id);
        self.server.touch();
        self.active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
fn try_acquire_client(active_clients: &AtomicUsize, max_clients: usize) -> bool {
    let mut current = active_clients.load(Ordering::Acquire);
    while current < max_clients {
        match active_clients.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
    false
}

#[cfg(unix)]
fn handle_socket_client(
    server: Arc<Server>,
    stream: UnixStream,
    conn_id: u64,
    _guard: ClientGuard,
) {
    let Ok(write_stream) = stream.try_clone() else {
        return;
    };
    let Ok(sink) = ReplySink::socket(&server, conn_id, write_stream) else {
        return;
    };
    let mut reader = BufReader::new(stream);
    loop {
        let incoming = match read_line_capped(&mut reader, MAX_FRAME_BYTES) {
            Ok(FrameRead::Line(bytes)) => Incoming::Frame(bytes),
            Ok(FrameRead::TooLarge) => Incoming::TooLarge,
            Ok(FrameRead::Eof) => Incoming::Eof,
            Err(_) => Incoming::IoError,
        };
        server.touch();
        let reply = match incoming {
            Incoming::Eof | Incoming::IoError => break,
            Incoming::TooLarge => {
                Response::error(0, "frame_too_large", "request exceeds frame limit")
            }
            Incoming::Frame(frame) => match serde_json::from_slice::<Request>(&frame) {
                Err(error) => Response::error(0, "invalid_argument", error.to_string()),
                Ok(req) if req.method == "shutdown" && req.params.is_object() => {
                    // Shared socket mode: shutdown closes only this client's connection.
                    let _ = sink.send(Response::success(req.id, json!({"ok": true})));
                    break;
                }
                Ok(req) => match server.dispatch(conn_id, &sink, req) {
                    Ok(None) => continue,
                    Ok(Some(resp)) | Err(resp) => resp,
                },
            },
        };
        if sink.send(reply).is_err() {
            break;
        }
    }
}

#[cfg(unix)]
pub(super) fn serve_socket_until(
    config: ServeConfig,
    socket_path: &Path,
    exit: &ExitDeadline,
) -> i32 {
    let bound = match crate::socket::bind(socket_path) {
        Ok(crate::socket::BindOutcome::Bound(bound)) => bound,
        Ok(crate::socket::BindOutcome::AlreadyRunning) => return 0,
        Err(error) => {
            eprintln!(
                "toshi-code-search: socket {}: {error}",
                socket_path.display()
            );
            return 1;
        }
    };
    disk::configure_limits(config.pool_capacity, config.prewarm_max_bytes);
    let idle_secs = config.idle_secs;
    let server = Arc::new(Server::new(
        ServeMode::Socket,
        MAX_SOCKET_PENDING_SEARCHES,
        Some(bound.token().to_owned()),
    ));
    for _ in 0..MAX_SOCKET_SEARCHES {
        let server = server.clone();
        thread::spawn(move || server.process_queue());
    }
    let active_clients = Arc::new(AtomicUsize::new(0));
    let next_conn_id = AtomicU64::new(1);
    let mut work_was_active = false;
    loop {
        match bound.poll_readable(TICK) {
            Ok(true) => loop {
                match bound.accept_same_uid() {
                    Ok(crate::socket::AcceptResult::Stream(stream)) => {
                        if !try_acquire_client(&active_clients, MAX_SOCKET_CLIENTS) {
                            continue;
                        }
                        server.touch();
                        work_was_active = true;
                        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                        let guard = ClientGuard {
                            server: server.clone(),
                            active_clients: active_clients.clone(),
                            conn_id,
                        };
                        let client_server = server.clone();
                        let _ = thread::Builder::new()
                            .name(format!("search-client-{conn_id}"))
                            .spawn(move || {
                                handle_socket_client(client_server, stream, conn_id, guard);
                            });
                    }
                    Ok(crate::socket::AcceptResult::RejectedPeer) => continue,
                    Ok(crate::socket::AcceptResult::WouldBlock) => break,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                        break;
                    }
                }
            },
            Ok(false) => {}
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
            }
        }
        let clients = active_clients.load(Ordering::Acquire);
        let in_flight = server.in_flight.load(Ordering::Acquire);
        let prewarm_in_flight = disk::prewarm_in_flight();
        if clients > 0 || in_flight > 0 || prewarm_in_flight > 0 {
            server.touch();
            work_was_active = true;
            continue;
        }
        if work_was_active {
            server.touch();
            work_was_active = false;
        }
        let elapsed = server
            .last_activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .elapsed();
        if !bound.still_bound() || idle_exit_due(idle_secs, in_flight, prewarm_in_flight, elapsed) {
            break;
        }
    }
    exit.arm();
    server.stop();
    let _ = server.ready.wait_timeout_while(
        server
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        TICK,
        |_| server.in_flight.load(Ordering::Acquire) != 0,
    );
    drop(bound);
    disk::shutdown_if_started();
    0
}
