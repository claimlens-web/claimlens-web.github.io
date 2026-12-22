/**
 * Kinetic SVG PII Airlock & Cross-Origin Telemetry Topology controller (960x300).
 * Drives optical light pulses, crimson IPI barrier shockwaves, Helios Amber consent pulses,
 * and Emerald -> Orbital Cyan cross-origin beams without mutating state.
 */

export class TopologyViz {
  constructor(svgRoot) {
    this.svg = svgRoot;
    this._timers = [];
  }

  _byId(id) {
    return this.svg ? this.svg.querySelector(`#${id}`) : null;
  }

  _clearTimers() {
    while (this._timers.length) {
      clearTimeout(this._timers.pop());
    }
  }

  _setNodeState(nodeId, tone) {
    const node = this._byId(nodeId);
    if (!node) return;
    node.classList.remove("is-emerald", "is-crimson", "is-amber", "is-cyan");
    if (tone) {
      node.classList.add(`is-${tone}`);
    }
  }

  _firePacket(pathId, toneClass, delayMs = 0) {
    const el = this._byId(pathId);
    if (!el) return;
    const run = () => {
      el.classList.remove(
        "is-firing",
        "topo-packet-emerald",
        "topo-packet-crimson",
        "topo-packet-amber",
        "topo-packet-cyan",
      );
      void el.getBoundingClientRect();
      el.classList.add(`topo-packet-${toneClass}`, "is-firing");
    };
    if (delayMs > 0) {
      this._timers.push(setTimeout(run, delayMs));
    } else {
      run();
    }
  }

  _triggerShockwave(delayMs = 280) {
    const ring = this._byId("topo-shield-ring");
    if (!ring) return;
    const run = () => {
      ring.classList.remove("is-shockwave");
      void ring.getBoundingClientRect();
      ring.classList.add("is-shockwave");
    };
    this._timers.push(setTimeout(run, delayMs));
  }

  setAwaitingConsent(active) {
    const halo = this._byId("topo-consent-halo");
    if (halo) {
      halo.classList.toggle("is-pulsing", Boolean(active));
    }
    this._setNodeState("node-consent", active ? "amber" : "emerald");
    if (active) {
      this._firePacket("pkt-rules-to-consent", "amber", 0);
    }
  }

  updateLabels({ piiMasked = 0, ipiBlocked = 0, peerHost = "Origin 2 Peer", byokLabel = "Optional BYOK" } = {}) {
    const setSub = (id, text) => {
      const el = this._byId(id);
      if (el) el.textContent = text;
    };
    setSub("node-airlock-sub", `${piiMasked} Masked · 0 B Out`);
    setSub("node-quarantine-sub", ipiBlocked > 0 ? `${ipiBlocked} Vector(s) Held` : "0 Threats");
    setSub("node-peer-sub", peerHost.length > 20 ? `${peerHost.slice(0, 19)}…` : peerHost);
    setSub("node-byok-sub", byokLabel);
  }

  pulseCleanAudit({ piiMasked = 0, peerHost = "Origin 2 Peer" } = {}) {
    this._clearTimers();
    this.setAwaitingConsent(false);
    this.updateLabels({ piiMasked, ipiBlocked: 0, peerHost });
    this._setNodeState("node-intake", "emerald");
    this._setNodeState("node-airlock", "emerald");
    this._setNodeState("node-quarantine", null);
    this._setNodeState("node-rules", "emerald");
    this._setNodeState("node-consent", "emerald");
    this._setNodeState("node-peer", null);
    this._setNodeState("node-byok", null);

    this._firePacket("pkt-intake-to-airlock", "emerald", 0);
    this._firePacket("pkt-airlock-to-rules", "emerald", 260);
    this._firePacket("pkt-rules-to-consent", "emerald", 520);
  }

  pulseIpiBlocked({ piiMasked = 0, ipiBlocked = 1, peerHost = "Origin 2 Peer" } = {}) {
    this._clearTimers();
    this.setAwaitingConsent(false);
    this.updateLabels({ piiMasked, ipiBlocked, peerHost });
    this._setNodeState("node-intake", "crimson");
    this._setNodeState("node-airlock", "crimson");
    this._setNodeState("node-quarantine", "crimson");
    this._setNodeState("node-rules", "emerald");
    this._setNodeState("node-consent", "amber");
    this._setNodeState("node-peer", null);

    this._firePacket("pkt-intake-to-airlock", "crimson", 0);
    this._triggerShockwave(250);
    this._firePacket("pkt-airlock-to-quarantine", "crimson", 290);
    // Clean redacted claim data still flows safely into deterministic rules after quarantine
    this._firePacket("pkt-airlock-to-rules", "emerald", 560);
  }

  pulsePeerApproved({ piiMasked = 0, ipiBlocked = 0, peerHost = "Origin 2 Peer" } = {}) {
    this._clearTimers();
    this.setAwaitingConsent(false);
    this.updateLabels({ piiMasked, ipiBlocked, peerHost });
    this._setNodeState("node-consent", "emerald");
    this._setNodeState("node-peer", "cyan");
    this._firePacket("pkt-consent-to-peer", "cyan", 0);
  }

  pulseByokActive({ modelLabel = "Direct BYOK" } = {}) {
    this._setNodeState("node-byok", "emerald");
    const sub = this._byId("node-byok-sub");
    if (sub) sub.textContent = modelLabel;
    this._firePacket("pkt-consent-to-byok", "emerald", 0);
  }
}
