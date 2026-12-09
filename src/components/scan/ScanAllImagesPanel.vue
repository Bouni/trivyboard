<script setup lang="ts">
// ScanAllImagesPanel — "Scan all images" button plus live batch progress.
//
// The batch runs server-side (POST /api/batches/images): the backend queues
// one scan job per local Docker image and runs them one after another, so
// the batch keeps going if this page is closed. On mount we re-attach to a
// batch that is still running.
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import {
  AlertTriangle, CheckCircle2, CircleSlash, Clock, ExternalLink, Layers,
  Loader2, X, XCircle,
} from "@lucide/vue";
import { api, ApiRequestError } from "@/lib/api";
import type { JobStatus, ScanBatch, ScanListEntry } from "@/lib/types";
import { useToast } from "@/composables/useToast";
import { useUiStore } from "@/stores/ui";
import { cn } from "@/lib/utils";
import Button from "@/components/ui/Button.vue";
import ConfirmDialog from "@/components/ui/ConfirmDialog.vue";

const props = defineProps<{
  // Scanners selected in the scan options card.
  scanners: string[];
  // Number of images currently listed (for the button label / confirm text).
  imageCount: number;
  // Disable starting a batch (e.g. a single scan is running, daemon down).
  disabled?: boolean;
}>();

const POLL_MS = 2000;

const router = useRouter();
const toast = useToast();
const ui = useUiStore();

const batch = ref<ScanBatch | null>(null);
const starting = ref(false);
const cancelling = ref(false);
const confirmOpen = ref(false);
const scanStats = ref<Record<string, ScanListEntry>>({});
let pollTimer: ReturnType<typeof setTimeout> | null = null;
let unmounted = false;

const running = computed(() => !!batch.value && !batch.value.done);
const finished = computed(() => batch.value ? batch.value.total - batch.value.pending : 0);
const progress = computed(() =>
  batch.value && batch.value.total > 0 ? Math.round((finished.value / batch.value.total) * 100) : 0,
);
const current = computed(() => batch.value?.jobs.find((j) => j.status === "running" || j.status === "processing"));

function stopPolling() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

async function poll() {
  if (!batch.value || unmounted) return;
  try {
    const res = await api.getBatch(batch.value.id);
    batch.value = res.batch;
  } catch (e) {
    // Backend restarted (batches are in memory) — stop tracking.
    if (e instanceof ApiRequestError && e.status === 404) {
      toast.toast.warning("Scan-all batch no longer available", {
        description: "The backend was probably restarted.",
      });
      batch.value = null;
      return;
    }
  }
  if (batch.value && !batch.value.done && !unmounted) {
    pollTimer = setTimeout(poll, POLL_MS);
  }
}

function attach(b: ScanBatch) {
  stopPolling();
  batch.value = b;
  if (!b.done) pollTimer = setTimeout(poll, POLL_MS);
}

// Load vulnerability counts for finished scans whenever another one completes.
watch(
  () => batch.value?.completed ?? 0,
  async (n) => {
    if (n === 0) return;
    try {
      const list = await api.listScans();
      scanStats.value = Object.fromEntries(list.map((s) => [s.id, s]));
    } catch {
      /* counts are optional */
    }
  },
  { immediate: true },
);

watch(
  () => batch.value?.done,
  (done, wasDone) => {
    if (!done || wasDone !== false || !batch.value) return;
    const b = batch.value;
    const parts = [`${b.completed} completed`];
    if (b.failed) parts.push(`${b.failed} failed`);
    if (b.cancelled) parts.push(`${b.cancelled} cancelled`);
    const fn = b.failed ? toast.toast.warning : toast.toast.success;
    fn("Scan all images finished", { description: parts.join(", ") });
  },
);

onMounted(async () => {
  try {
    const res = await api.getActiveBatch();
    if (res.batch && !unmounted) attach(res.batch);
  } catch {
    /* older backend without batch support — button will report the error */
  }
});

onUnmounted(() => {
  unmounted = true;
  stopPolling();
});

async function start() {
  confirmOpen.value = false;
  starting.value = true;
  try {
    const res = await api.createImageBatch(props.scanners.length ? props.scanners : undefined);
    attach(res.batch);
    toast.toast.info("Scanning all images", {
      description: `${res.batch.total} images queued, scanned one after another.`,
    });
  } catch (e) {
    if (e instanceof ApiRequestError && e.code === "BATCH_ACTIVE") {
      const id = (e.details as { batchId?: string } | undefined)?.batchId;
      if (id) {
        const res = await api.getBatch(id);
        attach(res.batch);
      }
      toast.toast.info("A scan-all batch is already running");
    } else {
      toast.toast.error("Could not start scan", {
        description: e instanceof Error ? e.message : String(e),
      });
    }
  } finally {
    starting.value = false;
  }
}

async function cancel() {
  if (!batch.value) return;
  cancelling.value = true;
  try {
    await api.cancelBatch(batch.value.id);
    await poll();
  } finally {
    cancelling.value = false;
  }
}

function dismiss() {
  stopPolling();
  batch.value = null;
}

function openScan(scanId: string) {
  ui.openScan(scanId, "dashboard");
  router.push({ name: "dashboard", params: { scanId } });
}

function duration(startedAt?: number, completedAt?: number): string {
  if (!startedAt) return "";
  const ms = (completedAt ?? Date.now()) - startedAt;
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

const STATUS_STYLE: Record<JobStatus, string> = {
  queued: "text-muted-foreground",
  running: "text-emerald-500",
  processing: "text-emerald-500",
  completed: "text-emerald-600 dark:text-emerald-400",
  failed: "text-destructive",
  cancelled: "text-muted-foreground",
};
</script>

<template>
  <div class="space-y-3">
    <div class="flex items-center justify-between gap-2 rounded-md border border-border bg-muted/30 p-3">
      <div class="text-xs text-muted-foreground">
        <span v-if="running">
          Scanning all images: <strong class="text-foreground">{{ finished }}/{{ batch?.total }}</strong> done<span v-if="current">, now <code class="font-mono">{{ current.value }}</code></span>.
        </span>
        <span v-else>Scan every local image one after another with the selected scanners. Results show up in the scans list.</span>
      </div>
      <div class="flex shrink-0 items-center gap-2">
        <Button
            v-if="running"
            variant="outline"
            size="sm"
            class="border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
            :disabled="cancelling"
            @click="cancel"
        >
          <XCircle class="mr-1.5 h-4 w-4" />
          Cancel all
        </Button>
        <Button
            v-else
            variant="outline"
            size="sm"
            :disabled="disabled || starting || imageCount === 0 || scanners.length === 0"
            @click="confirmOpen = true"
        >
          <Loader2 v-if="starting" class="mr-2 h-4 w-4 animate-spin" />
          <Layers v-else class="mr-2 h-4 w-4" />
          Scan all images ({{ imageCount }})
        </Button>
      </div>
    </div>

    <div v-if="batch" class="rounded-md border border-border">
      <div class="flex items-center justify-between gap-2 border-b border-border px-3 py-2">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <span class="font-medium">Scan all images</span>
          <span class="text-emerald-600 dark:text-emerald-400">{{ batch.completed }} completed</span>
          <span v-if="batch.failed" class="text-destructive">{{ batch.failed }} failed</span>
          <span v-if="batch.cancelled" class="text-muted-foreground">{{ batch.cancelled }} cancelled</span>
          <span v-if="batch.pending" class="text-muted-foreground">{{ batch.pending }} pending</span>
        </div>
        <button
            v-if="batch.done"
            type="button"
            class="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
            title="Dismiss"
            @click="dismiss"
        >
          <X class="h-4 w-4" />
        </button>
      </div>

      <div class="h-1 w-full bg-muted">
        <div
            :class="cn('h-1 transition-all', batch.failed ? 'bg-yellow-500' : 'bg-emerald-500')"
            :style="{ width: `${progress}%` }"
        />
      </div>

      <ul class="max-h-[320px] divide-y divide-border overflow-y-auto">
        <li v-for="job in batch.jobs" :key="job.id" class="flex items-center gap-2 px-3 py-1.5 text-xs">
          <Loader2 v-if="job.status === 'running' || job.status === 'processing'" :class="cn('h-3.5 w-3.5 shrink-0 animate-spin', STATUS_STYLE[job.status])" />
          <CheckCircle2 v-else-if="job.status === 'completed'" :class="cn('h-3.5 w-3.5 shrink-0', STATUS_STYLE[job.status])" />
          <XCircle v-else-if="job.status === 'failed'" :class="cn('h-3.5 w-3.5 shrink-0', STATUS_STYLE[job.status])" />
          <CircleSlash v-else-if="job.status === 'cancelled'" :class="cn('h-3.5 w-3.5 shrink-0', STATUS_STYLE[job.status])" />
          <Clock v-else :class="cn('h-3.5 w-3.5 shrink-0', STATUS_STYLE[job.status])" />

          <code class="min-w-0 flex-1 truncate font-mono" :title="job.error || job.value">{{ job.value }}</code>

          <template v-if="job.status === 'completed' && job.scanId && scanStats[job.scanId]">
            <span
                v-if="scanStats[job.scanId].critical"
                class="rounded bg-red-500/10 px-1.5 py-0.5 font-medium text-red-600 dark:text-red-400"
            >{{ scanStats[job.scanId].critical }} critical</span>
            <span class="text-muted-foreground">{{ scanStats[job.scanId].totalVulnerabilities }} vulns</span>
          </template>
          <span v-else-if="job.status === 'failed'" class="max-w-[40%] truncate text-destructive" :title="job.error">{{ job.error || 'failed' }}</span>
          <span v-else-if="job.status === 'queued'" class="text-muted-foreground">queued</span>

          <span class="w-12 shrink-0 text-right tabular-nums text-muted-foreground">{{ duration(job.startedAt, job.completedAt) }}</span>

          <button
              v-if="job.status === 'completed' && job.scanId"
              type="button"
              class="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-emerald-600 hover:bg-emerald-500/10 dark:text-emerald-400"
              @click="openScan(job.scanId)"
          >
            Open <ExternalLink class="h-3 w-3" />
          </button>
          <span v-else class="w-[52px] shrink-0" />
        </li>
      </ul>

      <div v-if="batch.skipped.length" class="flex items-start gap-1.5 border-t border-border px-3 py-2 text-[11px] text-muted-foreground">
        <AlertTriangle class="mt-px h-3.5 w-3.5 shrink-0 text-yellow-500" />
        <span>
          Skipped {{ batch.skipped.length }}:
          <span v-for="(s, i) in batch.skipped" :key="s.image" :title="s.reason">
            <code class="font-mono">{{ s.image }}</code><span v-if="i < batch.skipped.length - 1">, </span>
          </span>
          (no tag or digest)
        </span>
      </div>
    </div>

    <ConfirmDialog
        :open="confirmOpen"
        title="Scan all images?"
        :message="`This queues a scan for each of the ${imageCount} local images. They run one after another on the server and can take a while. You can leave this page and come back.`"
        confirm-label="Scan all"
        @confirm="start"
        @cancel="confirmOpen = false"
    />
  </div>
</template>
