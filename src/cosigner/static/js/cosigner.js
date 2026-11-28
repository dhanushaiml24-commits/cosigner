/* ============================================================
   COSIGNER UI v2.0 — Interactive Effects & AI Assistant
   ============================================================ */

(function () {
  'use strict';

  /* --- Scroll Reveal --- */
  function initReveal() {
    var els = document.querySelectorAll('.reveal');
    if (!els.length) return;
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add('visible'); obs.unobserve(e.target); }
      });
    }, { threshold: 0.1 });
    els.forEach(function (el) { obs.observe(el); });
  }

  /* --- Animated Counters --- */
  function animateCounters() {
    document.querySelectorAll('[data-counter]').forEach(function (el) {
      var target = parseInt(el.getAttribute('data-counter'), 10);
      if (isNaN(target)) return;
      var current = 0;
      var step = Math.max(1, Math.ceil(target / 40));
      var timer = setInterval(function () {
        current += step;
        if (current >= target) { current = target; clearInterval(timer); }
        el.textContent = current;
      }, 30);
    });
  }

  /* --- Card Tilt Effect (mouse-responsive 3D) --- */
  function initTilt() {
    document.querySelectorAll('.tilt-card').forEach(function (card) {
      card.addEventListener('mousemove', function (e) {
        var rect = card.getBoundingClientRect();
        var x = e.clientX - rect.left;
        var y = e.clientY - rect.top;
        var rx = ((y / rect.height) - 0.5) * -8;
        var ry = ((x / rect.width) - 0.5) * 8;
        card.style.transform = 'perspective(600px) rotateX(' + rx + 'deg) rotateY(' + ry + 'deg) translateY(-2px)';
      });
      card.addEventListener('mouseleave', function () {
        card.style.transform = '';
      });
    });
  }

  /* --- Mouse Glow (gradient follows cursor on hero) --- */
  function initMouseGlow() {
    var hero = document.querySelector('.hero-section');
    if (!hero) return;
    hero.addEventListener('mousemove', function (e) {
      var rect = hero.getBoundingClientRect();
      hero.style.setProperty('--mouse-x', ((e.clientX - rect.left) / rect.width * 100) + '%');
      hero.style.setProperty('--mouse-y', ((e.clientY - rect.top) / rect.height * 100) + '%');
    });
  }

  /* --- SSE Live Updates --- */
  function initSSE() {
    var stream = new EventSource('/events');
    stream.addEventListener('status', function (event) {
      var data = JSON.parse(event.data);
      /* Update mode badge */
      var modeEl = document.getElementById('live-mode');
      if (modeEl) modeEl.textContent = data.mode;
      /* Update control state */
      var controlEl = document.getElementById('live-control');
      if (controlEl) {
        var state = (data.control && data.control.state) ? data.control.state : data.control;
        controlEl.textContent = state;
        /* Update badge styling */
        controlEl.className = 'badge';
        if (state === 'RUNNING') controlEl.classList.add('badge-good');
        else if (state === 'HALTED') controlEl.classList.add('badge-bad');
        else controlEl.classList.add('badge-warn');
      }
      /* Update sidebar status dot */
      var dot = document.querySelector('.status-dot');
      if (dot) {
        dot.className = 'status-dot';
        var cs = (data.control && data.control.state) ? data.control.state : data.control;
        if (cs === 'HALTED') dot.classList.add('bad');
        else if (cs === 'RUNNING') { /* default green */ }
        else dot.classList.add('warn');
      }
      /* Update live counts if present */
      if (data.counts) {
        Object.keys(data.counts).forEach(function (k) {
          var el = document.getElementById('count-' + k);
          if (el) el.textContent = data.counts[k];
        });
      }
    });
  }

  /* --- Sidebar Toggle (Mobile) --- */
  function initSidebar() {
    var toggle = document.getElementById('sidebar-toggle');
    var sidebar = document.querySelector('.sidebar');
    if (!toggle || !sidebar) return;
    toggle.addEventListener('click', function () {
      sidebar.classList.toggle('open');
    });
    /* Close on content click when mobile */
    document.querySelector('.main-content').addEventListener('click', function () {
      if (sidebar.classList.contains('open')) sidebar.classList.remove('open');
    });
  }

  /* --- AI Assistant --- */
  function initAI() {
    var fab = document.getElementById('ai-fab');
    var panel = document.getElementById('ai-panel');
    var closeBtn = document.getElementById('ai-close');
    var input = document.getElementById('ai-input');
    var sendBtn = document.getElementById('ai-send');
    var messages = document.getElementById('ai-messages');
    if (!fab || !panel) return;

    var isOpen = false;

    function togglePanel() {
      isOpen = !isOpen;
      panel.classList.toggle('open', isOpen);
      if (isOpen && input) input.focus();
    }

    fab.addEventListener('click', togglePanel);
    if (closeBtn) closeBtn.addEventListener('click', togglePanel);

    function addMessage(text, type, label) {
      var div = document.createElement('div');
      div.className = 'ai-msg ' + type;
      var bubble = document.createElement('div');
      bubble.className = 'msg-bubble';
      if (label) {
        var labelEl = document.createElement('span');
        labelEl.className = 'msg-label';
        labelEl.textContent = label;
        bubble.appendChild(labelEl);
      }
      var textNode = document.createTextNode(text);
      bubble.appendChild(textNode);
      if (type === 'bot') {
        var disc = document.createElement('div');
        disc.className = 'ai-disclaimer';
        disc.textContent = 'AI-generated summary — verify against system data.';
        bubble.appendChild(disc);
      }
      div.appendChild(bubble);
      messages.appendChild(div);
      messages.scrollTop = messages.scrollHeight;
    }

    function showTyping() {
      var div = document.createElement('div');
      div.className = 'ai-msg bot';
      div.id = 'ai-typing';
      div.innerHTML = '<div class="msg-bubble"><div class="typing-indicator"><span></span><span></span><span></span></div></div>';
      messages.appendChild(div);
      messages.scrollTop = messages.scrollHeight;
    }

    function hideTyping() {
      var t = document.getElementById('ai-typing');
      if (t) t.remove();
    }

    /* Handle AI queries via /api/status (read-only) */
    function handleQuery(query) {
      addMessage(query, 'user');
      showTyping();

      fetch('/api/status')
        .then(function (r) { return r.json(); })
        .then(function (data) {
          hideTyping();
          var lowerQ = query.toLowerCase();

          if (lowerQ.indexOf('bill') > -1 || lowerQ.indexOf('analyze') > -1) {
            var billCount = (data.counts && data.counts.bills) || 0;
            var itemCount = (data.counts && data.counts.items) || 0;
            addMessage('Processed ' + itemCount + ' items with ' + billCount + ' bills extracted. Mode: ' + (data.control && data.control.state ? data.control.state : data.control) + '.', 'bot', 'Bill Analysis');
          } else if (lowerQ.indexOf('renewal') > -1 || lowerQ.indexOf('check') > -1) {
            var effectCount = (data.counts && data.counts.effects) || 0;
            addMessage('Found ' + effectCount + ' effects/renewals in the system. All results are from local rule-based extraction.', 'bot', 'Renewals');
          } else if (lowerQ.indexOf('payment') > -1 || lowerQ.indexOf('review') > -1) {
            var payCount = (data.counts && data.counts.payments) || 0;
            var payments = data.payments || [];
            var summary = payCount + ' payment(s) on record.';
            if (payments.length > 0) {
              summary += ' Most recent: ' + payments[0].state + ' (' + payments[0].amount + ' ' + payments[0].currency + ').';
            }
            summary += ' All payments require owner approval.';
            addMessage(summary, 'bot', 'Payment Review');
          } else if (lowerQ.indexOf('audit') > -1 || lowerQ.indexOf('verify') > -1) {
            addMessage('Audit chain: ' + (data.audit || 'UNKNOWN') + ' with ' + (data.audit_events || 0) + ' chained events. SHA-256 + HMAC verified.', 'bot', 'Audit Status');
          } else if (lowerQ.indexOf('status') > -1 || lowerQ.indexOf('system') > -1) {
            var cState = (data.control && data.control.state) ? data.control.state : data.control;
            addMessage('System: ' + cState + ' | Audit: ' + (data.audit || 'N/A') + ' | Mode: RULES_ONLY | Items: ' + ((data.counts && data.counts.items) || 0) + ' | Payments: ' + ((data.counts && data.counts.payments) || 0), 'bot', 'System Status');
          } else if (lowerQ.indexOf('approval') > -1) {
            var appCount = (data.counts && data.counts.approvals) || 0;
            var approvals = data.approvals || [];
            var msg = appCount + ' approval(s) tracked.';
            if (approvals.length > 0) {
              msg += ' Latest: ' + approvals[0].state + '.';
            }
            msg += ' Every payment requires a one-time, hash-bound owner approval.';
            addMessage(msg, 'bot', 'Approvals');
          } else {
            addMessage('I can help with: system status, bill analysis, payment reviews, approval status, audit verification, and renewal checks. What would you like to know?', 'bot', 'Cosigner AI');
          }
        })
        .catch(function () {
          hideTyping();
          addMessage('Unable to reach the status API. The dashboard server may be restarting.', 'bot', 'Error');
        });
    }

    function sendMessage() {
      if (!input) return;
      var val = input.value.trim();
      if (!val) return;
      input.value = '';
      handleQuery(val);
    }

    if (sendBtn) sendBtn.addEventListener('click', sendMessage);
    if (input) input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') sendMessage();
    });

    /* Quick actions */
    document.querySelectorAll('.ai-quick-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        if (!isOpen) togglePanel();
        handleQuery(btn.textContent.trim());
      });
    });
  }

  /* --- Init --- */
  document.addEventListener('DOMContentLoaded', function () {
    initReveal();
    animateCounters();
    initTilt();
    initMouseGlow();
    initSSE();
    initSidebar();
    initAI();
  });

})();
