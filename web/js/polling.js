/* Snapshot polling and SSE connection management */
'use strict';

var KPolling = {
  HISTORY_PENDING: 'pending',
  HISTORY_LOADED: 'loaded',
  UI_LIVE: 'live',
  UI_OFFLINE: 'offline',
  FAIL_THRESHOLD: 2,
  RUN_STOPPED: 'stopped',
  RUN_STARTING: 'starting',
  RUN_RUNNING: 'running',
  timer: null,
  evtSource: null,
  runState: 'stopped',
  historyState: 'pending',
  uiState: 'live',
  failCount: 0,

  setRunState: function(next) {
    if (next !== this.RUN_STOPPED && next !== this.RUN_STARTING &&
        next !== this.RUN_RUNNING) return;
    this.runState = next;
  },

  isRunning: function() {
    return this.runState === this.RUN_RUNNING ||
           this.runState === this.RUN_STARTING;
  },

  start: function() {
    if (this.isRunning()) return;
    this.setRunState(this.RUN_STARTING);
    var self = this;
    /* Load history first, then start polling to avoid prevSnap races */
    var startPolling = function() {
      if (self.runState !== self.RUN_STARTING) return;
      self.poll();
      self.timer = setInterval(self.poll.bind(self), KState.pollInterval);
      self.setRunState(self.RUN_RUNNING);
    };
    this.loadHistory().then(startPolling, startPolling);
    this.connectSSE();
  },

  stop: function() {
    this.setRunState(this.RUN_STOPPED);
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.evtSource) {
      this.evtSource.close();
      this.evtSource = null;
    }
  },

  /* Fetch historical snapshots on initial load to backfill charts */
  loadHistory: function() {
    return fetch('/api/history')
      .then(function(r) { return r.json(); })
      .then(function(data) {
        if (!data.snapshots || !data.snapshots.length) return;
        var snaps = data.snapshots;
        for (var i = 0; i < snaps.length; i++) {
          KState.pushSnap(snaps[i]);
          if (i > 0) KCharts.update(snaps[i], snaps[i - 1]);
        }
        KState.prevSnap = snaps[snaps.length - 1];
        /* Seed glow levels from last two history snapshots */
        if (snaps.length >= 2)
          KTelemetry.onSnapshot(snaps[snaps.length - 1], snaps[snaps.length - 2]);
        KPolling.historyState = KPolling.HISTORY_LOADED;
      })
      .catch(function() {});
  },

  poll: function() {
    if (KState.isPaused()) return;
    fetch('/api/snapshot')
      .then(function(r) { return r.json(); })
      .then(function(snap) {
        var prev = KState.prevSnap;
        KState.pushSnap(snap);
        KState.prevSnap = snap;

        KGauges.update(snap, prev);
        KCharts.update(snap, prev);
        KTelemetry.onSnapshot(snap, prev);
        KState.setConnectionState(KState.CONNECTION_ONLINE);
        KPolling.failCount = 0;
        KPolling.setUiState(KPolling.UI_LIVE);
      })
      .catch(function() {
        KState.setConnectionState(KState.CONNECTION_OFFLINE);
        KPolling.failCount++;
        if (KPolling.failCount >= KPolling.FAIL_THRESHOLD)
          KPolling.setUiState(KPolling.UI_OFFLINE);
      });

    /* Guest name changes rarely; fetch in parallel, not chained */
    fetch('/stats')
      .then(function(r) { return r.json(); })
      .then(function(s) {
        if (s.guest) document.getElementById('guest').textContent = s.guest;
      })
      .catch(function() {});
  },

  connectSSE: function() {
    if (this.evtSource) {
      this.evtSource.close();
      this.evtSource = null;
    }

    this.evtSource = new EventSource('/api/events');
    this.evtSource.addEventListener('syscall', function(e) {
      try {
        var d = JSON.parse(e.data);
        KEvents.addEvent('syscall', d);
        KTelemetry.onSyscallEvent(d);
      } catch(err) {}
    });
    this.evtSource.addEventListener('process', function(e) {
      try {
        var d = JSON.parse(e.data);
        KEvents.addEvent('process', d);
      } catch(err) {}
    });
    this.evtSource.onopen = function() {
      KState.setConnectionState(KState.CONNECTION_ONLINE);
      KPolling.setUiState(KPolling.UI_LIVE);
    };
    this.evtSource.onerror = function() {
      KState.setConnectionState(KState.CONNECTION_OFFLINE);
    };
  },

  setUiState: function(next) {
    if (next !== this.UI_LIVE && next !== this.UI_OFFLINE) return;
    if (this.uiState === next) return;
    this.uiState = next;
    /* Notify the Kernel House to pause/show offline state */
    if (typeof KHouse !== 'undefined') {
      if (next === this.UI_OFFLINE) {
        KHouse.showOffline();
      } else {
        KHouse.hideOffline();
      }
    }
  }
};
