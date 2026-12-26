// actions.mjs — one authorization selector for rendered controls and clicks.
// Reports describe outcomes; they never grant an action by their verdict text.

import { canEnter, canPreview, stepLockReason } from './flow.mjs';
import { confirmState } from './apply-gate-ui.mjs';
import { testFolderValue } from './browse.mjs';

export const PERMISSION_READ_WAIT = 'Wait for the permission read to finish, then try again';
export const APPLY_WRITING_WAIT = 'Apply is writing. Wait for it to finish.';
export const STOP_PENDING_WAIT = 'Wait for Stop to finish.';
export const EARLIER_PREVIEW_WAIT = 'Wait for the earlier preview to finish.';
export const CONNECT_PENDING_WAIT = 'Wait for Connect to finish.';

function result(enabled, reason = '', render = true) {
  const out = { enabled: !!enabled, reason: enabled ? '' : reason };
  if (!render) out.render = false;
  return out;
}

export function actionId(action, extra = {}) {
  if (action === 'to-step') {
    if (extra.step === 'apply') return 'preview-apply';
    if (extra.step === 'scan') return 'scan-again';
    if (extra.step === 'verify') return 'verify';
    return 'enter-' + String(extra.step || '');
  }
  if (action === 'preview' || action === 'preview-again') return 'preview-apply';
  if (action === 'start-scan') return 'scan';
  if (action === 'start-verify') return 'verify';
  if (action === 'enter-confirm') return 'continue-to-confirm';
  if (action === 'new-spec') return 'start-new-spec';
  return action;
}

function anyRunning(vm) {
  return Object.values(vm.ops || {}).some((phase) => phase === 'running');
}

function launchAllowed(vm) {
  if (vm.connecting) return result(false, CONNECT_PENDING_WAIT);
  if (vm.previewUnsettled) return result(false, EARLIER_PREVIEW_WAIT);
  if (vm.stopPending) return result(false, STOP_PENDING_WAIT);
  if (vm.pendingRead) return result(false, PERMISSION_READ_WAIT);
  if (vm.buildBusy) return result(false, 'Wait for the current build to finish.');
  if (vm.flow.spec && !vm.specFresh) return result(false, 'The examples changed since this spec was accepted. Read them again on the Build spec screen.');
  if (anyRunning(vm)) return result(false, 'Wait for the current operation to finish.');
  return null;
}

// actionState answers enabled and one plain reason. extra carries data-step for
// navigation. render=false is reserved for Back with no enterable destination.
export function actionState(vm, id, extra = {}) {
  const flow = vm.flow || {};
  const ops = vm.ops || {};
  switch (id) {
    case 'connect':
      if (vm.disconnecting) return result(false, 'Disconnecting. Wait before reconnecting.');
      return result(!!vm.canConnect && !vm.connecting, vm.connecting ? 'Connecting…' : 'Enter server, export, uid and gid.');
    case 'use-as-test-folder':
      if (vm.proofInFlight) return result(false, 'A proof is already running. Wait for it to finish.');
      return result(flow.connected && vm.selectionKind === 'dir' && vm.selectedDirConfirmed && !vm.pendingRead,
        vm.pendingRead ? PERMISSION_READ_WAIT : 'Select a folder first.');
    case 'set-test-folder': {
      if (vm.proofInFlight) return result(false, 'A proof is already running. Wait for it to finish.');
      const folder = testFolderValue(vm);
      if (!folder.trim()) return result(false, 'Enter or select a test folder first.');
      if (vm.testFolderConfirmed === false ||
          (vm.testFolderConfirmed === undefined && vm.selectionKind === 'dir' && vm.selectedDirConfirmed === false && folder === vm.testFolderSelectedPath)) {
        return result(false, 'Select a folder first.');
      }
      return result(flow.connected && ops.capture !== 'running', 'Wait for the current capture to finish.');
    }
    case 'use-as-folder-example':
    case 'use-as-file-example': {
      const kind = id === 'use-as-folder-example' ? 'dir' : 'file';
      return result(flow.connected && vm.proofState === 'proven' && vm.selectionKind === kind && vm.selectedHasView && !vm.buildBusy && !vm.pendingRead,
        vm.pendingRead ? PERMISSION_READ_WAIT : `Read a ${kind === 'dir' ? 'folder' : 'file'} before marking it.`);
    }
    case 'use-spec': {
      if (!vm.markedDir || !vm.markedFile) return result(false, 'Needs a folder example and a file example.');
      const expired = vm.proofState === 'expired';
      return result(flow.connected && !vm.buildBusy && !vm.captureRefusal && !expired,
        expired ? 'Safe-read proof expired. Choose the test folder again.' : vm.pendingRead ? PERMISSION_READ_WAIT : vm.captureRefusal || '');
    }
    case 'continue-scan': {
      if (vm.buildBusy) return result(false, 'Wait for the current build to finish.');
      if (vm.flow.spec && !vm.specFresh) return result(false, 'The examples changed since this spec was accepted. Read them again on the Build spec screen.');
      // Navigation is safe while a read settles. Start Scan/Preview remains
      // disabled by the same pending-read reason on the destination screen.
      return result(canEnter(flow, 'scan') && !anyRunning(vm), 'The current spec cannot enter Scan.');
    }
    case 'scan':
    case 'scan-again': {
      if (id === 'scan-again' && flow.current === 'build' && vm.pendingRead) {
        return result(canEnter(flow, 'scan'), 'The current spec cannot enter Scan.');
      }
      const blocked = launchAllowed(vm);
      if (blocked) return blocked;
      return result(flow.connected && vm.folderOk && canEnter(flow, 'scan'), 'Choose a valid folder and accepted spec first.');
    }
    case 'verify': {
      const blocked = launchAllowed({ ...vm, pendingRead: false });
      if (blocked) return blocked;
      return result(canEnter(flow, 'verify') && vm.folderOk, 'Apply must finish before Verify.');
    }
    case 'preview-apply': {
      const scanResult = flow.current === 'scan' && !vm.scanEdit;
      const blocked = launchAllowed({ ...vm, pendingRead: scanResult ? vm.pendingRead : false });
      if (blocked) return blocked;
      const outdated = flow.current === 'scan' && flow.scan?.outdated;
      return result(canPreview(flow) && !outdated,
        outdated ? 'This Scan is from before Apply. Scan again or Verify first.' : 'A fresh complete Scan with differences is required.');
    }
    case 'continue-to-confirm':
      return result(!!flow.preview?.previewId && !vm.previewExpired && ops.preview !== 'running',
        vm.previewExpired ? 'This preview expired. Run the preview again.' : 'A usable preview is required.');
    case 'apply-now': {
      if (vm.connecting) return result(false, CONNECT_PENDING_WAIT);
      if (vm.previewUnsettled) return result(false, EARLIER_PREVIEW_WAIT);
      if (vm.stopPending) return result(false, STOP_PENDING_WAIT);
      if (!vm.specFresh) return result(false, 'The examples changed since this spec was accepted.');
      const cs = confirmState({
        previewId: flow.preview?.previewId || '', previewExpired: !!vm.previewExpired,
        ackRecovery: !!vm.acks?.ackRecovery, ackCanary: !!vm.acks?.ackCanary,
        wholeExportRoot: !!vm.wholeExportRoot, ackWholeExport: !!vm.acks?.ackWholeExport,
      });
      return result(cs.canApply && ops.apply !== 'running', cs.reasons[0] || (ops.apply === 'running' ? APPLY_WRITING_WAIT : 'Apply cannot start.'));
    }
    case 'cancel-scan': {
      if (vm.connecting) return result(false, CONNECT_PENDING_WAIT);
      const name = ops.scan === 'running' ? 'scan' : ops.preview === 'running' ? 'preview' : null;
      if (!name) return result(false, 'No running Scan or Preview.');
      const cancelling = name === 'scan' ? vm.scanCancelling : vm.previewCancelling;
      return result(!cancelling, 'Cancelling…');
    }
    case 'start-new-spec':
      return result(flow.connected && !anyRunning(vm) && !vm.buildBusy,
        'Start a new spec is available after the current operation finishes.');
    case 'save-spec':
      return result(vm.saveAvailable && ops.save !== 'running', ops.save === 'running' ? 'Saving…' : 'Build or load a spec before saving.');
    case 'logs-refresh':
      return result(!vm.logsLoading, 'Loading logs…');
    case 'browse-up':
      if (vm.browseAtExportTop) return result(false, 'Already at the top of the export.');
      if (vm.browseDialogOpen) return result(!vm.browseLoading, 'Wait for the current folder listing.');
      return result(!extra.disabled, 'Wait for the current folder listing.');
    case 'tree-open':
      return result(vm.treeGoToInsideExport !== false, 'Choose a path inside the export.');
    case 'browse-choose':
      return result(vm.browseCanChoose === undefined ? !extra.disabled : vm.browseCanChoose, 'This object cannot be chosen here.');
    case 'browse-pick':
      return result(!extra.disabled, 'This object cannot be chosen here.');
    case 'tree-select':
      return result(!extra.disabled, 'This object cannot be chosen here.');
    case 'disconnect':
      if (vm.connecting) return result(false, 'Connecting. Wait before disconnecting.');
      if (ops.apply === 'running') return result(false, APPLY_WRITING_WAIT);
      if (vm.disconnecting) return result(false, vm.disconnectPendingReason || 'Disconnecting…');
      return result(!!flow.connected || ops.apply === 'unknown', 'Not connected.');
    case 'back': {
      const current = flow.current;
      if (current === 'connect') return result(false, 'No previous step is available.', false);
      const requested = extra.step;
      if (canEnter(flow, requested)) return result(true);
      const candidates = current === 'scan'
        ? ['apply', 'build', 'connect']
        : current === 'verify'
          ? ['apply', 'scan', 'connect']
          : ['scan', 'build', 'connect'];
      const fallback = candidates.find((step) => step !== current && canEnter(flow, step));
      return result(!!fallback, 'No previous step is available.', !!fallback);
    }
    default:
      if (id.startsWith('enter-')) {
        const step = id.slice(6);
        if (ops.apply === 'running') return result(false, APPLY_WRITING_WAIT);
        return result(canEnter(flow, step), stepLockReason(flow, step));
      }
      // Stateless tree, disclosure, log, finish and dialog controls still pass
      // through this selector: they have no authorization restriction.
      return result(true);
  }
}
