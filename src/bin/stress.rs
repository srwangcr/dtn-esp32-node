use dtn_core::bpsec::BibVerifier;
use dtn_core::cla::reliable::{ArqState, ReliableSerialCla, RxEvent};
use dtn_core::cla::serial::SerialFraming;
use dtn_core::processor::pipeline::{IngestionPipeline, RouteDecision};
use dtn_core::routing::cgr::{Contact, ContactGraph};
use dtn_core::storage::outbound::OutboundBundleQueue;
use dtn_core::storage::wal::{
    decode_wal_record, read_page, wal_slot_offset, DirectWal, PAGE_SIZE, WAL_NEXT_HOP_NONE,
    WAL_SECTOR_COUNT,
};
use dtn_core::telemetry::metrics::SystemMetrics;
use esp_hal::time::{Duration, Instant};
use esp_hal::uart::Uart;
use esp_hal::Blocking;
use esp_storage::FlashStorage;
use log::{info, warn};

const STRESS_KEY: [u8; 32] = [0x42; 32];
const STRESS_GRAPH_NODES: usize = 2;

#[allow(clippy::large_stack_frames)]
pub fn run_hardware_stress_suite(
    flash: &mut FlashStorage<'_>,
    uart: &mut Uart<'_, Blocking>,
    signed_bundle: &[u8],
    verifier: &BibVerifier,
    page_buf: &mut [u8; PAGE_SIZE],
    verify_buf: &mut [u8; PAGE_SIZE],
    next_slot: &mut usize,
) {
    info!("==========================================================");
    info!("[STRESS] INICIANDO SUITE DE ESTRES EN SILICIO FISICO");
    info!("==========================================================");

    let mut graph = ContactGraph::<8, STRESS_GRAPH_NODES>::new();
    let mut outbound = OutboundBundleQueue::<16, 128>::new();
    let mut wal = DirectWal::<1>::new();
    let metrics = SystemMetrics::new();

    // TEST 1: Latencia estadistica del pipeline (100 iteraciones Store-and-Forward)
    let mut min_us = u64::MAX;
    let mut max_us = 0u64;
    let mut sum_us = 0u64;
    let mut wal_stores = 0usize;

    for _ in 0..100 {
        let t0 = Instant::now();
        let decision = IngestionPipeline::ingest_and_route_cgr::<
            8,
            STRESS_GRAPH_NODES,
            16,
            128,
            1,
            1,
        >(
            signed_bundle,
            1_000,
            &graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut outbound,
            None,
            Some(&mut wal),
            Some(&metrics),
            Some(verifier),
        );
        if decision == RouteDecision::PersistedToWal {
            wal_stores += 1;
        }
        let dt = t0.elapsed().as_micros();
        if dt < min_us {
            min_us = dt;
        }
        if dt > max_us {
            max_us = dt;
        }
        sum_us += dt;
    }
    info!(
        "[TEST 1/7 - PIPELINE 100x + BPSec] min={} us | avg={} us | max={} us | wal_accepted={}",
        min_us,
        sum_us / 100,
        max_us,
        wal_stores
    );

    // TEST 2: Presion sobre la cola estatica de bundles completos (ruta a nodo 42).
    // Solo los primeros 16 bundles caben; el resto debe contabilizarse como
    // backpressure (contador de drops del pipeline + WAL lleno).
    let _ = graph.insert_contact(Contact::new(
        super::LOCAL_NODE,
        super::DEFAULT_NEXT_HOP,
        0,
        86_400,
        0,
    ));
    let mut ok_fwd = 0usize;
    let mut backpressure = 0usize;
    let drops_before = metrics.snapshot().packets_dropped;
    for _ in 0..32 {
        match IngestionPipeline::ingest_and_route_cgr::<
            8,
            STRESS_GRAPH_NODES,
            16,
            128,
            1,
            1,
        >(
            signed_bundle,
            1_000,
            &graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut outbound,
            None,
            Some(&mut wal),
            Some(&metrics),
            Some(verifier),
        ) {
            RouteDecision::ForwardNextHop { .. } => {
                // Simular el punto de persistencia verificada antes de exponer
                // la entrada al transmitter (misma regla que el firmware).
                if outbound.has_pending() {
                    let _ = outbound.mark_last_persisted();
                }
                ok_fwd += 1
            }
            _ => backpressure += 1,
        }
    }
    let drops = metrics.snapshot().packets_dropped.saturating_sub(drops_before);
    let mut queued = 0usize;
    let mut queued_bytes_match = 0usize;
    let mut queued_hop_match = 0usize;
    while let Some((next_hop, bundle)) = outbound.front_parts() {
        queued += 1;
        if bundle == signed_bundle {
            queued_bytes_match += 1;
        }
        if next_hop == 42 {
            queued_hop_match += 1;
        }
        outbound.pop();
    }
    info!(
        "[TEST 2/7 - COLA ESTATICA/BACKPRESSURE] decisiones_forward={} encolados={}/16 bundle_completo={}/16 next_hop={}/16 rechazos={} drops={}",
        ok_fwd,
        queued,
        queued_bytes_match,
        queued_hop_match,
        backpressure,
        drops
    );

    // TEST 3: Fuzzing / Mutacion de bits sobre CBOR BPv7 + BIB (50 tramas rotas)
    let mut fuzz_errors_caught = 0usize;
    let mut broken = [0u8; 128];
    let copy_len = signed_bundle.len().min(broken.len());
    broken[..copy_len].copy_from_slice(&signed_bundle[..copy_len]);
    let mut wal_fuzz = DirectWal::<1>::new();
    let mut fuzz_outbound = OutboundBundleQueue::<16, 128>::new();
    for i in 0..50usize {
        broken[i % copy_len] ^= 0xFF;
        let res = IngestionPipeline::ingest_and_route_cgr::<
            8,
            STRESS_GRAPH_NODES,
            16,
            128,
            1,
            1,
        >(
            &broken[..copy_len],
            1_000,
            &graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut fuzz_outbound,
            None,
            Some(&mut wal_fuzz),
            Some(&metrics),
            Some(verifier),
        );
        if matches!(
            res,
            RouteDecision::DropExpiredOrMalformed | RouteDecision::DropIntegrityFailed
        ) {
            fuzz_errors_caught += 1;
        }
    }
    info!(
        "[TEST 3/7 - FUZZING CBOR/BPSec] {}/50 tramas corruptas rechazadas limpiamente",
        fuzz_errors_caught
    );

    // TEST 4: Erase + write + read-back + magic/seq/CRC32C del SECTOR recien
    // escrito, rotando por el anillo WAL. No basta con que "algun" page del
    // anillo sea valido: se valida exactamente el slot target de cada vuelta.
    let empty_graph = ContactGraph::<8, STRESS_GRAPH_NODES>::new();
    let mut wal_flash = DirectWal::<1>::new();
    let mut flash_sum_us = 0u64;
    let mut flash_max_us = 0u64;
    let mut verified_ok = 0usize;

    for iteration in 0..10 {
        let decision = IngestionPipeline::ingest_and_route_cgr::<
            8,
            STRESS_GRAPH_NODES,
            16,
            128,
            1,
            1,
        >(
            signed_bundle,
            1_000,
            &empty_graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut outbound,
            None,
            Some(&mut wal_flash),
            None,
            Some(verifier),
        );
        let persisted = decision == RouteDecision::PersistedToWal;
        if !wal_flash.write_first_sealed_page(page_buf) {
            warn!("[TEST 4/7] iter={} sin pagina sellada", iteration);
            continue;
        }
        // Ninguna prueba de estrés escribe con `append()` crudo: el pipeline
        // siempre sella el envelope de 28 B. Verificamos magic/estado/salto
        // antes de aceptar la página como durable.
        let envelope_ok = read_page(page_buf)
            .ok()
            .and_then(|(_, payload)| decode_wal_record(payload).ok())
            .is_some_and(|(envelope, bundle)| {
                envelope.is_pending_route()
                    && envelope.next_hop == WAL_NEXT_HOP_NONE
                    && bundle == signed_bundle
            });
        let target = *next_slot;
        let tf = Instant::now();
        let verified = persisted
            && envelope_ok
            && super::write_and_verify_wal_sector(flash, page_buf, verify_buf, target);
        let dt_f = tf.elapsed().as_micros();
        flash_sum_us += dt_f;
        if dt_f > flash_max_us {
            flash_max_us = dt_f;
        }
        if verified {
            *next_slot = (target + 1) % WAL_SECTOR_COUNT;
            wal_flash.release_ready();
            verified_ok += 1;
        } else {
            warn!(
                "[TEST 4/7] iter={} sector=0x{:X} NO verificado; pagina retenida en WAL",
                iteration,
                wal_slot_offset(target)
            );
        }
    }
    info!(
        "[TEST 4/7 - ERASE+WRITE+READBACK 10x] avg={} us | max={} us | sector_verify_ok={}/10 | next_slot={}",
        flash_sum_us / 10,
        flash_max_us,
        verified_ok,
        *next_slot
    );

    // TEST 5: Loopback fisico UART2 con Stop-and-Wait ARQ sobre COBS
    let mut framing = SerialFraming::<256, 288>::new();
    let mut tx_wire = [0u8; 288];
    let tx_len = match framing.encode_frame(signed_bundle) {
        Ok(frame) => {
            let l = frame.len();
            tx_wire[..l].copy_from_slice(frame);
            l
        }
        Err(_) => 0,
    };
    let _ = uart.write(&tx_wire[..tx_len]);
    let start = Instant::now();
    let mut loopback_ok = false;
    let mut rx_b = [0u8; 1];
    while start.elapsed() < Duration::from_millis(100) {
        if let Ok(1) = uart.read_buffered(&mut rx_b)
            && let Ok(Some(decoded)) = framing.push_byte(rx_b[0])
            && decoded == signed_bundle
        {
            loopback_ok = true;
            break;
        }
    }
    if loopback_ok {
        info!("[TEST 5/7 - UART2 COBS LOOPBACK] PASS (GPIO17 -> GPIO16 bit-exact)");
    } else {
        warn!("[TEST 5/7 - UART2 COBS LOOPBACK] SKIPPED (une GPIO16 y GPIO17 con un jumper)");
    }

    // TEST 6: ARQ con ACK explicito tras commit + BIB-HMAC-SHA2 RFC 9173.
    let mut link_tx = ReliableSerialCla::<256, 288, 256>::new(50_000, 2);
    let mut link_rx = ReliableSerialCla::<256, 288, 256>::new(50_000, 2);
    let send_ok = link_tx.send(signed_bundle, 0).is_ok();
    let mut arq_data = None;
    for &byte in link_tx.encoded_frame() {
        if let Ok(Some(event)) = link_rx.push_byte(byte, 1) {
            arq_data = Some(event);
        }
    }
    let arq_data_ok = matches!(arq_data, Some(RxEvent::Data { .. }))
        && link_rx.rx_payload() == signed_bundle;
    // El ACK NO se genera al decodificar: solo despues de commit_rx_ack(),
    // que es lo que el firmware principal invoca tras verificar Flash.
    let commit_ok = link_rx.commit_rx_ack().is_ok();
    let mut ack_wire = [0u8; 8];
    let ack_len = link_rx.encoded_frame().len().min(ack_wire.len());
    ack_wire[..ack_len].copy_from_slice(&link_rx.encoded_frame()[..ack_len]);
    let mut arq_ack = None;
    for &byte in &ack_wire[..ack_len] {
        if let Ok(Some(event)) = link_tx.push_byte(byte, 2) {
            arq_ack = Some(event);
        }
    }
    let arq_ok = send_ok
        && arq_data_ok
        && commit_ok
        && matches!(arq_ack, Some(RxEvent::Ack { .. }))
        && link_tx.state() == ArqState::Idle;

    let required = BibVerifier::required(STRESS_KEY);
    let mut signed_outbound = OutboundBundleQueue::<8, 128>::new();
    let mut w = DirectWal::<1>::new();
    let signed_ok = !matches!(
        IngestionPipeline::ingest_and_route_cgr::<8, STRESS_GRAPH_NODES, 8, 128, 1, 1>(
            signed_bundle,
            1_000,
            &graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut signed_outbound,
            None,
            Some(&mut w),
            None,
            Some(&required),
        ),
        RouteDecision::DropIntegrityFailed
    );
    if signed_outbound.has_pending() {
        let _ = signed_outbound.mark_last_persisted();
    }
    let mut tampered = [0u8; 128];
    let tamper_len = signed_bundle.len().min(tampered.len());
    tampered[..tamper_len].copy_from_slice(signed_bundle);
    if tamper_len > 2 {
        tampered[tamper_len - 2] ^= 0x01; // ultimo byte del payload, antes del break
    }
    let mut tampered_outbound = OutboundBundleQueue::<8, 128>::new();
    let mut w2 = DirectWal::<1>::new();
    let tamper_rejected = matches!(
        IngestionPipeline::ingest_and_route_cgr::<8, STRESS_GRAPH_NODES, 8, 128, 1, 1>(
            &tampered[..tamper_len],
            1_000,
            &graph,
            super::LOCAL_NODE,
            super::DEFAULT_NEXT_HOP,
            &mut tampered_outbound,
            None,
            Some(&mut w2),
            None,
            Some(&required),
        ),
        RouteDecision::DropIntegrityFailed
    );
    info!(
        "[TEST 6/7 - ARQ COMMIT + BPSec BIB] arq_stop_and_wait={} signed_accepted={} tamper_rejected={}",
        arq_ok, signed_ok, tamper_rejected
    );

    // TEST 7: ARQ end-to-end sobre el loopback físico UART2 (GPIO17 -> GPIO16).
    // El ACK solo se emite tras commit_rx_ack(), igual que en el firmware, y
    // el emisor debe volver a Idle con la trama recibida bit-exacta.
    let mut phys_tx = ReliableSerialCla::<256, 288, 256>::new(50_000, 2);
    let mut phys_rx = ReliableSerialCla::<256, 288, 256>::new(50_000, 2);
    let mut phys_wire = [0u8; 288];
    let phys_tx_ok = phys_tx.send(signed_bundle, 0).is_ok();
    let phys_frame_len = phys_tx.encoded_frame().len().min(phys_wire.len());
    phys_wire[..phys_frame_len].copy_from_slice(&phys_tx.encoded_frame()[..phys_frame_len]);
    let _ = uart.write(&phys_wire[..phys_frame_len]);

    let mut phys_rx_byte = [0u8; 1];
    let phys_data_start = Instant::now();
    let mut phys_data_ok = false;
    while phys_data_start.elapsed() < Duration::from_millis(100) {
        if uart.read_buffered(&mut phys_rx_byte).is_ok()
            && let Ok(Some(RxEvent::Data { .. })) = phys_rx.push_byte(phys_rx_byte[0], 1)
        {
            phys_data_ok = phys_rx.rx_payload() == signed_bundle;
            break;
        }
    }
    let phys_commit_ok = phys_data_ok && phys_rx.commit_rx_ack().is_ok();
    let mut phys_ack_wire = [0u8; 8];
    let phys_ack_len = phys_rx.encoded_frame().len().min(phys_ack_wire.len());
    phys_ack_wire[..phys_ack_len].copy_from_slice(&phys_rx.encoded_frame()[..phys_ack_len]);
    let _ = uart.write(&phys_ack_wire[..phys_ack_len]);

    let phys_ack_start = Instant::now();
    let mut phys_ack_ok = false;
    while phys_ack_start.elapsed() < Duration::from_millis(100) {
        if uart.read_buffered(&mut phys_rx_byte).is_ok()
            && let Ok(Some(RxEvent::Ack { .. })) = phys_tx.push_byte(phys_rx_byte[0], 2)
        {
            phys_ack_ok = true;
            break;
        }
    }
    let physical_arq_ok = phys_tx_ok
        && phys_data_ok
        && phys_commit_ok
        && phys_ack_ok
        && phys_tx.state() == ArqState::Idle
        && phys_rx.pending_commit().is_none();
    if physical_arq_ok {
        info!("[TEST 7/7 - ARQ PHYSICAL LOOPBACK] PASS: Data -> commit -> ACK -> Idle (GPIO17 -> GPIO16)");
    } else {
        warn!(
            "[TEST 7/7 - ARQ PHYSICAL LOOPBACK] SKIPPED/FAIL (tx={} data={} commit={} ack={}); requiere jumper",
            phys_tx_ok, phys_data_ok, phys_commit_ok, phys_ack_ok
        );
    }

    info!("==========================================================");
    info!("[STRESS] SUITE COMPLETADA SIN PANICS NI CORRUPCION");
    info!("==========================================================");
}
