#include "lm_audio_task.h"

#include <string.h>

#include "board_config.h"

/* See lm_audio_task.h. Pure policy core; ESP task skeleton at the
 * bottom behind ESP_PLATFORM. */

bool lm_audio_route_is_private(lm_audio_route_t route)
{
    return route == LM_AUDIO_ROUTE_GLASSES_PRIVATE;
}

bool lm_audio_task_init(lm_audio_task_t *task, int16_t *capture_storage,
                        size_t capture_samples, int16_t *playback_storage,
                        size_t playback_samples)
{
    if (task == NULL) {
        return false;
    }
    memset(task, 0, sizeof(*task));
    if (!lm_audio_ring_init(&task->capture_ring, capture_storage,
                            capture_samples) ||
        !lm_audio_ring_init(&task->playback_ring, playback_storage,
                            playback_samples)) {
        memset(task, 0, sizeof(*task));
        return false;
    }
    task->state = LM_AUDIO_TASK_IDLE;
    task->muted = true; /* fail-closed until the sense pin is read */
    return true;
}

static void discard_capture(lm_audio_task_t *task)
{
    lm_audio_ring_discard_zeroize(&task->capture_ring);
    task->priming_frames_remaining = 0;
}

static void discard_playback(lm_audio_task_t *task)
{
    lm_audio_ring_discard_zeroize(&task->playback_ring);
    task->playback_started = false;
}

void lm_audio_task_stop_all(lm_audio_task_t *task)
{
    if (task == NULL) {
        return;
    }
    discard_capture(task);
    discard_playback(task);
    task->state = LM_AUDIO_TASK_IDLE;
}

void lm_audio_task_set_link(lm_audio_task_t *task, bool connected,
                            bool session_authenticated)
{
    if (task == NULL) {
        return;
    }
    bool was_usable = task->connected && task->session_authenticated;
    task->connected = connected;
    task->session_authenticated = session_authenticated;
    if (was_usable && !(connected && session_authenticated)) {
        /* Disconnect/session loss: capture and answer speech stop
         * now, unsaved audio is discarded, and nothing resumes on
         * reconnect. A local prompt (pairing code) is owned by the
         * pairing flow, which stop_all()s on its own abort path. */
        if (task->state == LM_AUDIO_TASK_CAPTURING ||
            task->state == LM_AUDIO_TASK_DRAINING_CAPTURE ||
            (task->state == LM_AUDIO_TASK_PLAYING &&
             task->playback_kind == LM_AUDIO_PLAYBACK_ANSWER) ||
            (task->state == LM_AUDIO_TASK_DRAINING_PLAYBACK &&
             task->playback_kind == LM_AUDIO_PLAYBACK_ANSWER)) {
            lm_audio_task_stop_all(task);
        }
    }
}

void lm_audio_task_set_muted(lm_audio_task_t *task, bool muted)
{
    if (task == NULL) {
        return;
    }
    task->muted = muted;
    if (muted && (task->state == LM_AUDIO_TASK_CAPTURING ||
                  task->state == LM_AUDIO_TASK_DRAINING_CAPTURE)) {
        /* Physical mute cuts mic VDD; firmware aborts and discards
         * so a muted question is never sent. Playback is not the
         * mic and continues (state_machine.c). Unmute resumes
         * nothing: the next question needs a fresh deliberate start
         * and a fresh priming discard. */
        discard_capture(task);
        task->state = LM_AUDIO_TASK_IDLE;
    }
}

lm_err_t lm_audio_task_start_capture(lm_audio_task_t *task)
{
    if (task == NULL) {
        return LM_ERR_INVALID;
    }
    if (task->muted) {
        return LM_ERR_MUTED;
    }
    if (!task->connected || !task->session_authenticated) {
        return LM_ERR_DISCONNECTED;
    }
    if (task->state != LM_AUDIO_TASK_IDLE) {
        return LM_ERR_INVALID; /* half-duplex: one direction at a time */
    }
    discard_capture(task);
    task->priming_frames_remaining = LM_MIC_STARTUP_DISCARD_FRAMES;
    task->state = LM_AUDIO_TASK_CAPTURING;
    return LM_OK;
}

lm_err_t lm_audio_task_capture_push(
    lm_audio_task_t *task, const int16_t frame[LM_AUDIO_FRAME_SAMPLES])
{
    if (task == NULL || frame == NULL ||
        task->state != LM_AUDIO_TASK_CAPTURING) {
        return LM_ERR_INVALID;
    }
    if (task->muted) { /* mute raced the pump loop */
        discard_capture(task);
        task->state = LM_AUDIO_TASK_IDLE;
        return LM_ERR_MUTED;
    }
    if (task->priming_frames_remaining > 0) {
        /* INMP441 startup zeros after unmute (board_config.h):
         * discard, never store, so the question does not start
         * with ~260 ms of silence. TODO(bench): measure the real
         * zero run and add a wearer-visible ready signal. */
        task->priming_frames_remaining--;
        task->priming_frames_discarded++;
        return LM_OK;
    }
    if (!lm_audio_ring_push_frame(&task->capture_ring, frame)) {
        /* Overrun: a holed question must not be sent silently.
         * Fail the session; caller discards and stop_all()s. */
        discard_capture(task);
        task->state = LM_AUDIO_TASK_FAILED;
        return LM_ERR_HW;
    }
    return LM_OK;
}

lm_err_t lm_audio_task_finish_capture(lm_audio_task_t *task)
{
    if (task == NULL || task->state != LM_AUDIO_TASK_CAPTURING) {
        return LM_ERR_INVALID;
    }
    task->priming_frames_remaining = 0;
    task->state = LM_AUDIO_TASK_DRAINING_CAPTURE;
    return LM_OK;
}

bool lm_audio_task_capture_pop(lm_audio_task_t *task,
                               int16_t frame_out[LM_AUDIO_FRAME_SAMPLES])
{
    if (frame_out != NULL) {
        memset(frame_out, 0, LM_AUDIO_FRAME_BYTES);
    }
    if (task == NULL || frame_out == NULL ||
        (task->state != LM_AUDIO_TASK_CAPTURING &&
         task->state != LM_AUDIO_TASK_DRAINING_CAPTURE)) {
        return false;
    }
    bool got = lm_audio_ring_pop_frame(&task->capture_ring, frame_out);
    if (!got && task->state == LM_AUDIO_TASK_DRAINING_CAPTURE) {
        task->state = LM_AUDIO_TASK_IDLE; /* fully drained */
    }
    return got;
}

lm_err_t lm_audio_task_start_playback(lm_audio_task_t *task,
                                      lm_audio_playback_kind_t kind,
                                      lm_audio_route_t route,
                                      bool local_prompt_authorized)
{
    if (task == NULL || !lm_audio_route_is_private(route)) {
        /* No private route: fail closed to silence/text. There is
         * deliberately no phone-speaker value to fall back to. */
        return LM_ERR_INVALID;
    }
    switch (kind) {
    case LM_AUDIO_PLAYBACK_ANSWER:
        if (!task->connected || !task->session_authenticated) {
            return LM_ERR_DISCONNECTED;
        }
        break;
    case LM_AUDIO_PLAYBACK_LOCAL_PROMPT:
        if (!local_prompt_authorized) {
            return LM_ERR_INVALID; /* e.g. no open pairing window */
        }
        break;
    default:
        return LM_ERR_INVALID;
    }
    if (task->state != LM_AUDIO_TASK_IDLE) {
        return LM_ERR_INVALID;
    }
    discard_playback(task);
    task->playback_kind = kind;
    task->playback_started = false;
    task->state = LM_AUDIO_TASK_PLAYING;
    return LM_OK;
}

lm_err_t lm_audio_task_playback_enqueue(
    lm_audio_task_t *task, const int16_t frame[LM_AUDIO_FRAME_SAMPLES])
{
    if (task == NULL || frame == NULL ||
        (task->state != LM_AUDIO_TASK_PLAYING &&
         task->state != LM_AUDIO_TASK_DRAINING_PLAYBACK)) {
        return LM_ERR_INVALID;
    }
    if (!lm_audio_ring_push_frame(&task->playback_ring, frame)) {
        task->playback_refused_frames++; /* backpressure: caller keeps it */
        return LM_ERR_INVALID;
    }
    return LM_OK;
}

lm_err_t lm_audio_task_finish_playback(lm_audio_task_t *task)
{
    if (task == NULL || task->state != LM_AUDIO_TASK_PLAYING) {
        return LM_ERR_INVALID;
    }
    task->state = LM_AUDIO_TASK_DRAINING_PLAYBACK;
    return LM_OK;
}

bool lm_audio_task_playback_pop(lm_audio_task_t *task,
                                int16_t frame_out[LM_AUDIO_FRAME_SAMPLES])
{
    if (frame_out != NULL) {
        memset(frame_out, 0, LM_AUDIO_FRAME_BYTES);
    }
    if (task == NULL || frame_out == NULL ||
        (task->state != LM_AUDIO_TASK_PLAYING &&
         task->state != LM_AUDIO_TASK_DRAINING_PLAYBACK)) {
        return false;
    }
    if (!task->playback_started) {
        /* Prebuffer gate: hold first audio until enough is buffered
         * to ride out jitter — unless the stream already finished,
         * so a short prompt/answer still plays in full. */
        if (task->state == LM_AUDIO_TASK_PLAYING &&
            lm_audio_ring_available_frames(&task->playback_ring) <
                LM_AUDIO_PLAYBACK_PREBUFFER_FRAMES) {
            return false;
        }
        task->playback_started = true;
    }
    bool got = lm_audio_ring_pop_frame(&task->playback_ring, frame_out);
    if (!got) {
        if (task->state == LM_AUDIO_TASK_DRAINING_PLAYBACK) {
            task->state = LM_AUDIO_TASK_IDLE;
            task->playback_started = false;
            return false; /* played out; caller stops the speaker */
        }
        /* Underrun mid-answer: silence frame (ring pop zero-fills),
         * never a replay of stale speech. */
        return true;
    }
    return true;
}

/* ---- ESP-IDF task skeleton (compile-guarded, not wired in) ------- */

#ifdef ESP_PLATFORM
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "mic.h"
#include "mute.h"
#include "speaker.h"

/* Static ring storage: capture 1 s + playback 500 ms of int16.
 * TODO(bench): confirm internal RAM vs PSRAM placement and total
 * budget alongside camera frame buffers and the BLE stack. */
static int16_t s_capture_storage[LM_AUDIO_CAPTURE_RING_FRAMES *
                                 LM_AUDIO_FRAME_SAMPLES];
static int16_t s_playback_storage[LM_AUDIO_PLAYBACK_RING_FRAMES *
                                  LM_AUDIO_FRAME_SAMPLES];
static lm_audio_task_t s_task;
static TaskHandle_t s_handle = NULL;
static volatile bool s_running = false;

/*
 * Pump loop shape only. Known gaps before wiring into app_main:
 *   - Control API calls from another task would race this loop on
 *     the rings; needs a command queue / mutex design first.
 *   - Mic/speaker start/stop ownership vs lm_app actions is not
 *     reconciled; the shared I2S bus is half-duplex (mic.c).
 *   - Codec (Opus) at the transport edge is not integrated; frames
 *     move as PCM between ring and bus here.
 * TODO(bench): stack size, priority vs NimBLE/camera, stop latency
 * (DMA depth floor), pop on abort vs graceful silence tail.
 */
static void audio_pump_task(void *arg)
{
    (void)arg;
    int16_t frame[LM_AUDIO_FRAME_SAMPLES];
    while (s_running) {
        lm_audio_task_set_muted(&s_task, lm_mute_is_muted());
        if (s_task.state == LM_AUDIO_TASK_CAPTURING) {
            size_t read = 0;
            if (lm_mic_read(frame, LM_AUDIO_FRAME_SAMPLES, &read) == LM_OK &&
                read == LM_AUDIO_FRAME_SAMPLES) {
                lm_audio_task_capture_push(&s_task, frame);
            }
        } else if (s_task.state == LM_AUDIO_TASK_PLAYING ||
                   s_task.state == LM_AUDIO_TASK_DRAINING_PLAYBACK) {
            if (lm_audio_task_playback_pop(&s_task, frame)) {
                size_t written = 0;
                lm_speaker_write(frame, LM_AUDIO_FRAME_SAMPLES, &written);
            }
        }
        memset(frame, 0, sizeof(frame));
        vTaskDelay(pdMS_TO_TICKS(LM_AUDIO_FRAME_MS));
    }
    s_handle = NULL;
    vTaskDelete(NULL);
}

lm_err_t lm_audio_task_start_esp(void)
{
    if (s_handle != NULL) {
        return LM_OK;
    }
    if (!lm_audio_task_init(&s_task, s_capture_storage,
                            sizeof(s_capture_storage) / sizeof(int16_t),
                            s_playback_storage,
                            sizeof(s_playback_storage) / sizeof(int16_t))) {
        return LM_ERR_HW;
    }
    s_running = true;
    if (xTaskCreate(audio_pump_task, "lm_audio", 4096, NULL, 5,
                    &s_handle) != pdPASS) {
        s_running = false;
        return LM_ERR_HW;
    }
    return LM_OK;
}

lm_err_t lm_audio_task_stop_esp(void)
{
    s_running = false;
    lm_audio_task_stop_all(&s_task);
    /* The pump deletes itself at the next 20 ms tick; callers must
     * not restart until it has exited. TODO(bench): join properly
     * with a task notification once this is wired in. */
    return LM_OK;
}
#else
lm_err_t lm_audio_task_start_esp(void)
{
    return LM_ERR_NOT_SUPPORTED; /* host: pure core only */
}

lm_err_t lm_audio_task_stop_esp(void)
{
    return LM_ERR_NOT_SUPPORTED;
}
#endif
