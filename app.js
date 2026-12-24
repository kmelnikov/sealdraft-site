/**
 * SealDraft landing page interactivity:
 * - Live Focus Editor mini-simulator (Dark / Light / Sepia + Unicode word counter)
 * - Accessible FAQ accordions
 * - Copy CLI verification command button
 * Zero network requests, zero trackers, zero third-party dependencies.
 */

import { countWords } from "./verifier.js";

const APP_STATE = { pastedChars: 0, startTimeMs: null, goalWords: 50 };

function formatGoalLabel(words) {
  if (words >= APP_STATE.goalWords) {
    return "Goal reached — ready to finish";
  }
  const left = APP_STATE.goalWords - words;
  return left === 1 ? "1 word left" : `${left} words left`;
}

function updateEditorMetrics() {
  const textarea = document.getElementById("hero-editor-input");
  const countEl = document.getElementById("editor-word-count");
  const progressEl = document.getElementById("editor-progress-fill");
  const statusEl = document.getElementById("editor-goal-status");
  if (!textarea || !countEl || !progressEl || !statusEl) return;

  const words = countWords(textarea.value);
  countEl.textContent = `${words} / ${APP_STATE.goalWords}`;
  progressEl.style.width = `${Math.min(100, Math.round((words / APP_STATE.goalWords) * 100))}%`;
  statusEl.textContent = formatGoalLabel(words);
}

function initEditorSimulator() {
  const shell = document.getElementById("hero-editor-shell");
  const textarea = document.getElementById("hero-editor-input");
  const pasteEl = document.getElementById("editor-paste-count");
  if (!shell || !textarea) return;

  for (const btn of shell.querySelectorAll("[data-theme-choice]")) {
    btn.addEventListener("click", () => {
      shell.setAttribute("data-theme", btn.getAttribute("data-theme-choice") || "dark");
      for (const sibling of shell.querySelectorAll("[data-theme-choice]")) {
        sibling.classList.toggle("is-active", sibling === btn);
        sibling.setAttribute("aria-pressed", String(sibling === btn));
      }
    });
  }

  textarea.addEventListener("input", () => {
    if (APP_STATE.startTimeMs === null) APP_STATE.startTimeMs = Date.now();
    updateEditorMetrics();
  });

  textarea.addEventListener("paste", (ev) => {
    const pasted = ev.clipboardData?.getData("text") || "";
    APP_STATE.pastedChars += pasted.length;
    if (pasteEl) pasteEl.textContent = `pasted: ${APP_STATE.pastedChars} chars`;
  });

  updateEditorMetrics();
}

function initFaqAccordions() {
  for (const item of document.querySelectorAll(".faq-item")) {
    const btn = item.querySelector(".faq-trigger");
    if (!btn) continue;
    btn.addEventListener("click", () => {
      const nextOpen = !item.classList.contains("is-open");
      item.classList.toggle("is-open", nextOpen);
      btn.setAttribute("aria-expanded", String(nextOpen));
    });
  }
}

function initCopyButtons() {
  for (const btn of document.querySelectorAll("[data-copy-target]")) {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target || !navigator.clipboard) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(target.textContent || "");
        btn.textContent = "Copied ✓";
        window.setTimeout(() => { btn.textContent = original; }, 1800);
      } catch (err) {
        btn.textContent = err instanceof Error ? `Copy failed: ${err.message}` : "Copy failed";
      }
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initEditorSimulator();
  initFaqAccordions();
  initCopyButtons();
});
