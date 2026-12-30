(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SealApp = root.SealApp || {};
    root.SealApp.state = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  // Pure state machine: NEVER stores secrets (passphrase, key, plaintext, file bytes, generated password).
  function createAppStateMachine() {
    let state = {
      ready: 'initializing', // 'initializing' | 'ready' | 'not_ready'
      readyMessage: '',
      mode: 'encrypt', // 'encrypt' | 'decrypt'
      phase: 'idle', // 'idle' | 'selected' | 'running' | 'awaiting_save' | 'handed_off' | 'error'
      selectionGen: 0,
      jobSeq: 0,
      activeJobId: null,
      stage: null,
      fileMeta: null, // { displayName, byteLength, sizeTier, warningMessage }
      saveMeta: null, // { jobId, mode, candidateName, byteLength, nameChanged, nameChangeReasons, duplicateExample, sizeTier, delivered }
      error: null, // { code, message }
      handoffMessage: null,
    };

    const listeners = new Set();

    function snapshot() {
      return {
        ready: state.ready,
        readyMessage: state.readyMessage,
        mode: state.mode,
        phase: state.phase,
        selectionGen: state.selectionGen,
        jobSeq: state.jobSeq,
        activeJobId: state.activeJobId,
        stage: state.stage,
        fileMeta: state.fileMeta ? Object.assign({}, state.fileMeta) : null,
        saveMeta: state.saveMeta
          ? Object.assign({}, state.saveMeta, {
              nameChangeReasons: state.saveMeta.nameChangeReasons
                ? state.saveMeta.nameChangeReasons.slice()
                : [],
            })
          : null,
        error: state.error ? Object.assign({}, state.error) : null,
        handoffMessage: state.handoffMessage,
      };
    }

    function notify() {
      const snap = snapshot();
      for (const fn of listeners) {
        fn(snap);
      }
    }

    function subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    }

    function setReady(readyStatus, message) {
      if (readyStatus !== 'ready') {
        state.selectionGen += 1;
      }
      state.ready = readyStatus;
      state.readyMessage = message || '';
      notify();
    }

    function beginSelection() {
      if (state.ready !== 'ready' || state.phase === 'running') return null;
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'idle';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.error = null;
      state.handoffMessage = null;
      notify();
      return state.selectionGen;
    }

    function switchMode(newMode) {
      if (newMode !== 'encrypt' && newMode !== 'decrypt') return false;
      if (state.phase === 'running') return false;
      // Invalidate any pending selection/job/save and clear selection on tab switch
      state.selectionGen += 1;
      state.activeJobId = null;
      state.mode = newMode;
      state.phase = 'idle';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.error = null;
      state.handoffMessage = null;
      notify();
      return true;
    }

    function selectFile(fileMeta, expectedGen) {
      if (state.ready !== 'ready' || state.phase === 'running') return false;
      if (expectedGen !== undefined && state.selectionGen !== expectedGen) return false;
      state.activeJobId = null;
      state.phase = 'selected';
      state.stage = null;
      state.fileMeta = {
        displayName: String(fileMeta.displayName || ''),
        byteLength: fileMeta.byteLength,
        sizeTier: fileMeta.sizeTier || 'ok',
        warningMessage: fileMeta.warningMessage || null,
      };
      state.saveMeta = null;
      state.error = null;
      state.handoffMessage = null;
      notify();
      return true;
    }

    function rejectSelection(code, message, expectedGen) {
      if (state.phase === 'running') return false;
      if (expectedGen !== undefined && state.selectionGen !== expectedGen) return false;
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'error';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.handoffMessage = null;
      state.error = { code, message };
      notify();
      return true;
    }

    function startJob() {
      if (state.ready !== 'ready' || state.phase !== 'selected' || !state.fileMeta) {
        return null;
      }
      state.selectionGen += 1;
      state.jobSeq += 1;
      const jobId = state.jobSeq;
      state.activeJobId = jobId;
      state.phase = 'running';
      state.stage = 'reading';
      state.saveMeta = null;
      state.error = null;
      state.handoffMessage = null;
      notify();
      return jobId;
    }

    function updateStage(jobId, stage) {
      if (state.phase !== 'running' || state.activeJobId !== jobId) {
        return false;
      }
      state.stage = stage;
      notify();
      return true;
    }

    function completeJob(jobId, mode, resultMeta) {
      // Strictly gate: must match active running jobId and mode; prevents delayed/duplicate completions
      if (state.phase !== 'running' || state.activeJobId !== jobId || state.mode !== mode) {
        return false;
      }
      state.phase = 'awaiting_save';
      state.stage = null;
      state.error = null;
      state.saveMeta = {
        jobId,
        mode,
        candidateName: String(resultMeta.candidateName || ''),
        byteLength: resultMeta.byteLength,
        nameChanged: Boolean(resultMeta.nameChanged),
        nameChangeReasons: Array.isArray(resultMeta.nameChangeReasons)
          ? resultMeta.nameChangeReasons.slice()
          : [],
        duplicateExample: resultMeta.duplicateExample ? String(resultMeta.duplicateExample) : '',
        sizeTier: resultMeta.sizeTier || 'ok',
        delivered: false,
      };
      notify();
      return true;
    }

    function failJob(jobId, code, message) {
      if (state.phase !== 'running' || state.activeJobId !== jobId) {
        return false;
      }
      // Invalidate jobId and selection generation first so any delayed completion is discarded
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'error';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.handoffMessage = null;
      state.error = {
        code: code || 'UNKNOWN_ERROR',
        message: message || '処理を完了できません。開き直してください',
      };
      notify();
      return true;
    }

    function cancelJob(reasonMessage) {
      if (state.phase !== 'running') {
        return false;
      }
      // Invalidate jobId and selection generation before anything else
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'error';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.handoffMessage = null;
      state.error = {
        code: 'CANCELLED',
        message: reasonMessage || '中断しました。保存していません。再選択してください',
      };
      notify();
      return true;
    }

    function canSave(jobId, mode) {
      return Boolean(
        state.phase === 'awaiting_save' &&
          state.activeJobId === jobId &&
          state.saveMeta &&
          state.saveMeta.jobId === jobId &&
          state.saveMeta.mode === mode &&
          state.saveMeta.delivered === false
      );
    }

    function beginHandoff(jobId, mode) {
      if (!canSave(jobId, mode)) {
        return false;
      }
      // Atomically lock against double-click and transition to handed_off
      state.selectionGen += 1;
      state.saveMeta.delivered = true;
      state.activeJobId = null;
      state.phase = 'handed_off';
      state.stage = null;
      state.fileMeta = null;
      state.error = null;
      state.handoffMessage =
        'ブラウザに渡しました。ダウンロード一覧で名前とサイズを確認してください。確認できるまで原本を残してください';
      notify();
      return true;
    }

    function failHandoffBeforeStart(message) {
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'error';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.handoffMessage = null;
      state.error = {
        code: 'SAVE_START_FAILED',
        message: message || '保存を開始できません。保存していません。やり直してください',
      };
      notify();
    }

    function markHandoffUncertain(message) {
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'error';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.handoffMessage = null;
      state.error = {
        code: 'SAVE_UNCERTAIN',
        message:
          message || '保存結果を確認できません。空き容量とダウンロード一覧を確認してください',
      };
      notify();
    }

    function discardSave() {
      if (state.phase !== 'awaiting_save') return false;
      state.selectionGen += 1;
      state.activeJobId = null;
      state.phase = 'idle';
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      state.error = null;
      state.handoffMessage = null;
      notify();
      return true;
    }

    function resetForBackgroundOrLeave() {
      const wasRunning = state.phase === 'running';
      const hadPending =
        state.phase === 'selected' || state.phase === 'running' || state.phase === 'awaiting_save';
      state.selectionGen += 1;
      state.activeJobId = null;
      state.stage = null;
      state.fileMeta = null;
      state.saveMeta = null;
      if (hadPending) {
        state.phase = 'idle';
        state.error = null;
        state.handoffMessage = null;
      }
      notify();
      return { wasRunning, hadPending };
    }

    return {
      getState: snapshot,
      subscribe,
      setReady,
      beginSelection,
      switchMode,
      selectFile,
      rejectSelection,
      startJob,
      updateStage,
      completeJob,
      failJob,
      cancelJob,
      canSave,
      beginHandoff,
      failHandoffBeforeStart,
      markHandoffUncertain,
      discardSave,
      resetForBackgroundOrLeave,
    };
  }

  return Object.freeze({
    createAppStateMachine,
  });
});
