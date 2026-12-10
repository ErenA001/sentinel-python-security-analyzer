import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  BadgeCheck,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Code2,
  Database,
  FileJson,
  GitBranch,
  LockKeyhole,
  Maximize2,
  Minimize2,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { AI_SUMMARY_PROMPT, DEMO_SOURCE, DEMO_STAGES, PRESENTATION_SLIDES } from './presentationContent.js';
import './presentation.css';

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

function formatCount(value) {
  return Number.isFinite(Number(value)) ? Number(value).toLocaleString() : '0';
}

function SeverityPill({ severity }) {
  const value = String(severity || 'INFO').toLowerCase();
  return <span className={`pres-severity pres-severity-${value}`}>{severity || 'INFO'}</span>;
}

function SlideHeading({ number, eyebrow, title, subtitle, tag }) {
  return (
    <div className="pres-heading-row">
      <div>
        <p className="pres-eyebrow"><span />{number} / {eyebrow}</p>
        <h2>{title}</h2>
        <p className="pres-subtitle">{subtitle}</p>
      </div>
      {tag && <span className="pres-section-tag">{tag}</span>}
    </div>
  );
}

export default function PresentationMode({ onClose }) {
  const [slide, setSlide] = useState(0);
  const [theme, setTheme] = useState('midnight');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [demoStatus, setDemoStatus] = useState('idle');
  const [demoStep, setDemoStep] = useState(-1);
  const [demoResult, setDemoResult] = useState(null);
  const [demoError, setDemoError] = useState('');
  const [aiMode, setAiMode] = useState('local');
  const [aiSummary, setAiSummary] = useState(null);
  const [aiSummaryStatus, setAiSummaryStatus] = useState('idle');
  const [aiSummaryError, setAiSummaryError] = useState('');
  const [aiConsentOpen, setAiConsentOpen] = useState(false);
  const overlayRef = useRef(null);
  const abortRef = useRef(null);

  const result = demoResult?.result || null;
  const findings = result?.findings || [];
  const severityCounts = result?.severity_counts || {};
  const highRisk = (severityCounts.CRITICAL || 0) + (severityCounts.HIGH || 0);
  const typeCheck = result?.type_check || null;

  const goTo = useCallback((next) => {
    setSlide(Math.max(0, Math.min(PRESENTATION_SLIDES.length - 1, next)));
  }, []);

  const closePresentation = useCallback(() => {
    abortRef.current?.abort();
    if (document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    }
    onClose?.();
  }, [onClose]);

  const toggleFullscreen = useCallback(async () => {
    try {
      if (document.fullscreenElement) {
        await document.exitFullscreen();
      } else if (overlayRef.current?.requestFullscreen) {
        await overlayRef.current.requestFullscreen();
      }
    } catch {
      // Fullscreen is optional; the presentation remains usable in the viewport.
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((current) => current === 'midnight' ? 'projector' : 'midnight');
  }, []);

  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.body.style.overflow = previousOverflow;
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    const onFullscreenChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFullscreenChange);
    return () => document.removeEventListener('fullscreenchange', onFullscreenChange);
  }, []);

  useEffect(() => {
    const onKeyDown = (event) => {
      const target = event.target;
      const isTyping = target instanceof HTMLElement && (
        target.isContentEditable || target.closest('input, textarea, select, [contenteditable="true"]')
      );
      if (isTyping || aiConsentOpen) return;

      if (event.key === 'Escape') {
        event.preventDefault();
        closePresentation();
      } else if (event.key === 'ArrowRight' || event.key === 'PageDown') {
        event.preventDefault();
        goTo(slide + 1);
      } else if (event.key === 'ArrowLeft' || event.key === 'PageUp') {
        event.preventDefault();
        goTo(slide - 1);
      } else if (event.key === 'Home') {
        event.preventDefault();
        goTo(0);
      } else if (event.key === 'End') {
        event.preventDefault();
        goTo(PRESENTATION_SLIDES.length - 1);
      } else if (event.key.toLowerCase() === 'p') {
        event.preventDefault();
        toggleTheme();
      } else if (event.key.toLowerCase() === 'f') {
        event.preventDefault();
        toggleFullscreen();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [aiConsentOpen, closePresentation, goTo, slide, toggleFullscreen, toggleTheme]);

  const runLiveDemo = useCallback(async () => {
    if (demoStatus === 'running') return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setDemoStatus('running');
    setDemoStep(-1);
    setDemoError('');
    setDemoResult(null);
    setAiSummary(null);
    setAiSummaryStatus('idle');
    setAiSummaryError('');

    const request = fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'sentinel_presentation_demo.py',
        source: DEMO_SOURCE,
        include_bandit: true,
        include_mypy: true,
      }),
      signal: controller.signal,
    }).then(async (response) => {
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || `Local scan failed (${response.status}).`);
      return { payload };
    }).catch((error) => ({ error }));

    try {
      for (let index = 0; index < DEMO_STAGES.length; index += 1) {
        if (controller.signal.aborted) return;
        setDemoStep(index);
        await new Promise((resolve) => window.setTimeout(resolve, 620));
      }
      const outcome = await request;
      if (controller.signal.aborted) return;
      if (outcome.error) throw outcome.error;
      setDemoResult(outcome.payload);
      setDemoStep(DEMO_STAGES.length);
      setDemoStatus('complete');
      setSlide(3);
    } catch (error) {
      if (error?.name === 'AbortError' || controller.signal.aborted) return;
      setDemoError(error?.message || 'The local scan could not be completed. Check that the Flask API is running.');
      setDemoStatus('error');
    }
  }, [demoStatus]);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/health')
      .then((response) => response.ok ? response.json() : null)
      .then((payload) => {
        if (!cancelled && payload?.features?.ai_explanation_mode === 'nvidia') setAiMode('nvidia');
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const submitAiSummary = useCallback(async (consentGranted = false) => {
    if (!demoResult?.scan_id || aiSummaryStatus === 'loading') return;
    setAiSummaryStatus('loading');
    setAiSummaryError('');
    try {
      const response = await fetch('/api/assistant/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan_id: demoResult.scan_id,
          message: AI_SUMMARY_PROMPT,
          history: [],
          consent: aiMode === 'nvidia' && consentGranted,
        }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || `AI summary failed (${response.status}).`);
      setAiSummary(payload);
      setAiSummaryStatus('complete');
    } catch (error) {
      setAiSummaryError(error.message || 'Could not generate the scan summary.');
      setAiSummaryStatus('error');
    }
  }, [aiMode, aiSummaryStatus, demoResult]);

  const requestAiSummary = useCallback(() => {
    if (!demoResult?.scan_id) {
      setAiSummaryError('Run the live local analysis first.');
      setAiSummaryStatus('error');
      return;
    }
    if (aiMode === 'nvidia') {
      setAiConsentOpen(true);
      return;
    }
    submitAiSummary(false);
  }, [aiMode, demoResult, submitAiSummary]);

  const progress = useMemo(() => ((slide + 1) / PRESENTATION_SLIDES.length) * 100, [slide]);

  return (
    <section ref={overlayRef} className={`pres-overlay pres-${theme}`} role="dialog" aria-modal="true" aria-label="Sentinel interactive presentation">
      <div className="pres-frame">
        <header className="pres-topbar">
          <div className="pres-brand-lockup">
            <div className="pres-brand-mark"><ShieldCheck size={20} /></div>
            <div><strong>sentinel<span>.</span></strong><small>INTERACTIVE TECHNICAL WALKTHROUGH</small></div>
          </div>
          <div className="pres-top-center"><i /> LOCAL ANALYSIS PIPELINE <span>v0.8.2</span></div>
          <div className="pres-top-actions">
            <span className="pres-shortcut"><kbd>←</kbd><kbd>→</kbd> Navigate</span>
            <button className="pres-tool-button" type="button" onClick={toggleTheme} title="Switch theme (P)" aria-label="Switch presentation theme">
              <span>{theme === 'midnight' ? 'Projector' : 'Midnight'}</span><kbd>P</kbd>
            </button>
            <button className="pres-icon-button" type="button" onClick={toggleFullscreen} title="Toggle fullscreen (F)" aria-label="Toggle fullscreen">
              {isFullscreen ? <Minimize2 size={17} /> : <Maximize2 size={17} />}
            </button>
            <button className="pres-exit-button" type="button" onClick={closePresentation}>Exit <kbd>ESC</kbd></button>
          </div>
        </header>

        <main className="pres-stage" key={slide}>
          {slide === 0 && (
            <section className="pres-slide pres-cover-slide">
              <div className="pres-cover-copy">
                <p className="pres-eyebrow"><span /> PYTHON APPLICATION SECURITY / 0.8.2</p>
                <h1>From source code <em>to security intelligence.</em></h1>
                <p className="pres-cover-lead">Sentinel turns Python source into structured security evidence using AST analysis, focused rules and trusted scanner integrations.</p>
                <div className="pres-cover-actions">
                  <button className="pres-primary-button" type="button" onClick={() => goTo(1)}>Explore the architecture <ArrowRight size={17} /></button>
                  <span><kbd>→</kbd> Move through the walkthrough</span>
                </div>
                <div className="pres-cover-metrics">
                  <div><strong>08</strong><span>Custom rules</span></div>
                  <div><strong>02</strong><span>Scanner integrations</span></div>
                  <div><strong>01</strong><span>Local analysis pipeline</span></div>
                </div>
              </div>
              <div className="pres-cover-visual" aria-label="Animated Sentinel security analysis illustration">
                <div className="pres-orbit pres-orbit-outer" />
                <div className="pres-orbit pres-orbit-middle" />
                <div className="pres-orbit pres-orbit-inner" />
                <div className="pres-orbit-core"><ShieldCheck size={44} /><strong>SENTINEL</strong><small>STATIC ANALYSIS</small></div>
                <div className="pres-orbit-node pres-orbit-node-code"><Code2 size={19} /><span>PYTHON</span></div>
                <div className="pres-orbit-node pres-orbit-node-ast"><GitBranch size={19} /><span>AST</span></div>
                <div className="pres-orbit-node pres-orbit-node-scan"><Search size={19} /><span>SCAN</span></div>
                <div className="pres-orbit-node pres-orbit-node-db"><Database size={19} /><span>REPORT</span></div>
                <div className="pres-orbit-spark pres-spark-one" /><div className="pres-orbit-spark pres-spark-two" />
              </div>
              <div className="pres-cover-foot"><span>PROGRAMMING LANGUAGES · TOPIC 13</span><span>LOCAL-FIRST · SOURCE IS NEVER EXECUTED</span></div>
            </section>
          )}

          {slide === 1 && (
            <section className="pres-slide">
              <SlideHeading number="01" eyebrow="SYSTEM ARCHITECTURE" title="One pipeline. Multiple security lenses." subtitle="A single validated input moves through syntax-aware detection, optional scanners, type checking and local reporting." tag="PYTHON AST · BANDIT · MYPY" />
              <div className="pres-architecture-flow">
                {[
                  { icon: Code2, step: '01 / INPUT', title: 'Python or ZIP', detail: 'Validate name, encoding and size.' },
                  { icon: GitBranch, step: '02 / PARSE', title: 'AST parser', detail: 'Build a syntax tree; do not execute.' },
                  { icon: Search, step: '03 / DETECT', title: 'Custom rules', detail: 'Inspect eight focused code patterns.' },
                  { icon: Activity, step: '04 / NORMALIZE', title: 'Merge findings', detail: 'Deduplicate and retain scanner links.' },
                  { icon: FileJson, step: '05 / OUTPUT', title: 'Results', detail: 'Findings, severity and reports.' },
                ].map((node, index, items) => {
                  const Icon = node.icon;
                  return (
                    <div className="pres-flow-item-wrap" key={node.step}>
                      <article className={`pres-flow-node pres-flow-node-${index + 1}`}>
                        <div className="pres-flow-icon"><Icon size={21} /></div>
                        <small>{node.step}</small><strong>{node.title}</strong><p>{node.detail}</p>
                      </article>
                      {index < items.length - 1 && <div className="pres-flow-link"><i /></div>}
                    </div>
                  );
                })}
              </div>
              <div className="pres-architecture-branches">
                <article className="pres-branch-card"><div className="pres-branch-icon pres-branch-violet"><Search size={18} /></div><div><small>OPTIONAL SECURITY SCANNER</small><strong>Bandit</strong><p>Independent Python security checks. Findings are normalized with custom detections.</p></div><span className="pres-branch-tag">SUBPROCESS</span></article>
                <article className="pres-branch-card"><div className="pres-branch-icon pres-branch-blue"><Activity size={18} /></div><div><small>OPTIONAL TYPE CHECK</small><strong>mypy</strong><p>Type diagnostics are displayed separately; a type error is not automatically a vulnerability.</p></div><span className="pres-branch-tag">ISOLATED</span></article>
                <article className="pres-branch-card"><div className="pres-branch-icon pres-branch-green"><Database size={18} /></div><div><small>LOCAL PERSISTENCE</small><strong>SQLite + reports</strong><p>Store scan metadata and findings, then export JSON or HTML reports.</p></div><span className="pres-branch-tag">LOCAL</span></article>
              </div>
              <div className="pres-rule-strip"><div><strong>8</strong><span>Custom security rules</span></div>{['Secrets', 'eval / exec', 'Shell', 'Pickle', 'SQL', 'YAML', 'Weak hash', 'TLS'].map((label) => <span className="pres-rule-chip" key={label}>{label}</span>)}</div>
            </section>
          )}

          {slide === 2 && (
            <section className="pres-slide">
              <SlideHeading number="02" eyebrow="LIVE WALKTHROUGH" title="Watch a real static scan happen." subtitle="Run a deliberately unsafe teaching sample through your local Flask API. The sample is analyzed as text; it is never executed." tag="LOCAL DEMONSTRATION" />
              <div className="pres-demo-grid">
                <article className="pres-code-card">
                  <div className="pres-card-topline"><div><span className="pres-window-dots"><i /><i /><i /></span><strong>sentinel_presentation_demo.py</strong></div><span>PYTHON / SYNTHETIC</span></div>
                  <pre className="pres-code-body"><code>{DEMO_SOURCE.trimEnd().split('\n').map((line, index) => <span className="pres-code-line" key={`${index}-${line}`}><i>{String(index + 1).padStart(2, '0')}</i><b>{line || ' '}</b></span>)}</code></pre>
                  <div className="pres-code-note"><LockKeyhole size={14} /><span>Teaching fixture only. The credential-like value is fake, and the code is not run.</span></div>
                </article>
                <article className="pres-run-card">
                  <div className="pres-run-card-head"><div><p className="pres-eyebrow"><span /> LIVE LOCAL ANALYSIS</p><h3>Follow the pipeline</h3></div><span className="pres-local-badge"><i /> NO EXECUTION</span></div>
                  <div className="pres-demo-stages">
                    {DEMO_STAGES.map((stage, index) => {
                      const isDone = demoStep > index || demoStatus === 'complete';
                      const isActive = demoStep === index && demoStatus === 'running';
                      return (
                        <div className={`pres-demo-stage ${isDone ? 'is-done' : ''} ${isActive ? 'is-active' : ''}`} key={stage.title}>
                          <div className="pres-stage-marker">{isDone ? <Check size={14} /> : String(index + 1).padStart(2, '0')}</div>
                          <div><strong>{stage.title}</strong><small>{stage.detail}</small></div>
                          {isActive && <span className="pres-stage-spinner" />}
                        </div>
                      );
                    })}
                  </div>
                  <div className="pres-demo-progress"><i style={{ width: `${demoStatus === 'complete' ? 100 : demoStep < 0 ? 0 : ((demoStep + 1) / DEMO_STAGES.length) * 100}%` }} /></div>
                  <div className="pres-run-actions">
                    <button className="pres-primary-button" type="button" onClick={runLiveDemo} disabled={demoStatus === 'running'}>
                      {demoStatus === 'running' ? <><Activity size={16} className="pres-spin" /> Analyzing locally...</> : demoStatus === 'complete' ? <><RotateCcw size={16} /> Run again</> : <><Play size={16} /> Run live analysis</>}
                    </button>
                    {demoStatus === 'complete' && <span className="pres-complete-label"><CheckCircle2 size={15} /> Scan saved</span>}
                  </div>
                  {demoError && <div className="pres-demo-error" role="alert">{demoError}</div>}
                  <p className="pres-local-explainer">The browser sends this synthetic source to <code>POST /api/scan</code> on your local Sentinel server. Only scan metadata and findings are saved to SQLite; the submitted source is not stored.</p>
                </article>
              </div>
            </section>
          )}

          {slide === 3 && (
            <section className="pres-slide">
              <SlideHeading number="03" eyebrow="SCAN EVIDENCE" title="Findings you can inspect and verify." subtitle="The results below come from the live local scan on the previous slide. Security findings and type diagnostics remain separate." tag={demoResult ? 'LIVE SCAN RESULT' : 'AWAITING DEMO'} />
              {demoResult ? (
                <>
                  <div className="pres-results-overview">
                    <div className="pres-result-total"><small>TOTAL FINDINGS</small><strong>{formatCount(result?.total_findings)}</strong><span>{demoResult.file_name || 'sentinel_presentation_demo.py'}</span></div>
                    {SEVERITY_ORDER.map((severity) => <div className={`pres-result-severity pres-result-${severity.toLowerCase()}`} key={severity}><small>{severity}</small><strong>{formatCount(severityCounts[severity] || 0)}</strong></div>)}
                    <div className="pres-result-type"><small>TYPE CHECK</small><strong>{typeCheck?.status || 'not requested'}</strong><span>{formatCount(typeCheck?.error_count)} errors</span></div>
                  </div>
                  <div className="pres-findings-panel">
                    <div className="pres-findings-panel-head"><div><small>PRIORITIZED EVIDENCE</small><h3>{formatCount(findings.length)} finding records</h3></div><span>{formatCount(highRisk)} HIGH / CRITICAL</span></div>
                    <div className="pres-findings-list">
                      {findings.slice(0, 7).map((finding) => (
                        <article className="pres-finding-row" key={finding.finding_id}>
                          <SeverityPill severity={finding.severity} />
                          <div className="pres-finding-copy"><strong>{finding.title}</strong><small>{finding.rule_id} · {finding.file_path}:{finding.line_number}</small></div>
                          <span className="pres-finding-source">{finding.source === 'bandit' ? 'BANDIT' : 'AST RULE'}</span>
                        </article>
                      ))}
                      {findings.length === 0 && <p className="pres-empty-findings">No security findings were returned by this scan.</p>}
                    </div>
                    {findings.length > 7 && <p className="pres-more-findings">Showing the first 7 of {findings.length} findings. Open the main dashboard for the complete list.</p>}
                  </div>
                  <div className="pres-results-foot"><CheckCircle2 size={15} /> Scan ID: <code>{demoResult.scan_id}</code><span>·</span><span>Stored in local scan history</span><button type="button" onClick={() => goTo(4)}>How AI explains a finding <ArrowRight size={14} /></button></div>
                </>
              ) : (
                <div className="pres-results-empty"><div className="pres-empty-icon"><FileJson size={30} /></div><h3>No live evidence loaded yet</h3><p>Run the synthetic sample on slide 03 to populate this view with real findings from your local analyzer.</p><button className="pres-outline-button" type="button" onClick={() => goTo(2)}>Back to live walkthrough <ArrowLeft size={15} /></button></div>
              )}
            </section>
          )}

          {slide === 4 && (
            <section className="pres-slide">
              <SlideHeading number="04" eyebrow="AI-ASSISTED EXPLANATION" title="Explain the risk. Keep the human in control." subtitle="AI support is an explanation layer around existing findings. It does not create, remove or reclassify security detections." tag="OPTIONAL · EXPLICIT CONSENT" />
              <div className="pres-ai-flow">
                <article><div className="pres-ai-step-icon"><Search size={20} /></div><small>01 / SELECT</small><h3>Choose a finding</h3><p>Start with a rule, severity, confidence and a short redacted evidence line.</p></article>
                <div className="pres-ai-arrow"><ArrowRight size={20} /></div>
                <article><div className="pres-ai-step-icon"><LockKeyhole size={20} /></div><small>02 / MINIMIZE</small><h3>Redact context</h3><p>Only bounded finding metadata and masked evidence are prepared. Original source files are excluded.</p></article>
                <div className="pres-ai-arrow"><ArrowRight size={20} /></div>
                <article><div className="pres-ai-step-icon"><BadgeCheck size={20} /></div><small>03 / CONSENT</small><h3>Ask the user first</h3><p>External NVIDIA requests require explicit consent for each explanation or chat message.</p></article>
              </div>
              <div className="pres-ai-output-grid">
                <div className="pres-ai-output-card"><div className="pres-ai-output-header"><div className="pres-ai-avatar"><Sparkles size={18} /></div><div><strong>Sentinel Security Assistant</strong><small>LOCAL GUIDANCE OR NVIDIA NEMOTRON</small></div><span className="pres-ai-status"><i /> ADVISORY</span></div><div className="pres-ai-sections"><div><small>WHAT IT MEANS</small><p>Explain the detected code pattern in plain language.</p></div><div><small>WHY IT MATTERS</small><p>Describe possible impact without claiming exploitability is proven.</p></div><div><small>SAFER APPROACH</small><p>Offer a defensive mitigation and a safer coding pattern.</p></div><div><small>SAFE EXAMPLE</small><p>Show a small, reviewable example when it is useful.</p></div></div><div className="pres-ai-live-summary"><div className="pres-ai-live-summary-head"><div><small>LIVE SCAN SUMMARY</small><strong>{aiMode === 'nvidia' ? 'NVIDIA Nemotron' : 'Local guidance'}</strong></div><button className="pres-outline-button" type="button" onClick={requestAiSummary} disabled={aiSummaryStatus === 'loading' || !demoResult}>{aiSummaryStatus === 'loading' ? 'Generating...' : aiSummary ? 'Regenerate summary' : 'Generate AI summary'}</button></div>{aiSummary && <div className="pres-ai-summary-text" aria-live="polite">{aiSummary.reply}<small>{aiSummary.provider === 'nvidia' ? `Generated by ${aiSummary.model}` : 'Built-in local summary'} · Advisory output; verify against the findings.</small></div>}{aiSummaryError && <p className="pres-ai-summary-error" role="alert">{aiSummaryError}</p>}{!demoResult && <p className="pres-ai-summary-hint">Run the live scan first to generate a summary from real Sentinel findings.</p>}</div></div>
                <aside className="pres-ai-boundary"><Sparkles size={23} /><h3>AI is not the scanner</h3><p>AST rules and Bandit produce the findings. AI explains selected evidence; it does not execute code or automatically apply fixes.</p><div><Check size={14} /> Local fallback works without an API key</div><div><Check size={14} /> External requests are opt-in</div><div><Check size={14} /> Output is advisory and must be reviewed</div></aside>
              </div>
            </section>
          )}

          {slide === 5 && (
            <section className="pres-slide pres-finish-slide">
              <SlideHeading number="05" eyebrow="SECURITY MODEL & LIMITATIONS" title="Useful signals. Honest limitations." subtitle="Sentinel is a defensive developer aid. Its design reduces risk during analysis, while its findings still require human review." tag="DEFENCE IN DEPTH" />
              <div className="pres-trust-grid">
                <article><div className="pres-trust-icon"><Code2 size={19} /></div><small>ANALYSIS SAFETY</small><h3>Parse, never execute</h3><p>Submitted Python source is parsed into an AST. The analyzer does not import or run the submitted program.</p></article>
                <article><div className="pres-trust-icon"><GitBranch size={19} /></div><small>ARCHIVE SAFETY</small><h3>Inspect ZIP in memory</h3><p>Archive paths, entry counts and expanded sizes are checked. ZIP contents are not extracted to disk.</p></article>
                <article><div className="pres-trust-icon"><LockKeyhole size={19} /></div><small>DATA MINIMIZATION</small><h3>Keep source local</h3><p>SQLite stores scan metadata and findings, not complete submitted source files. Secret masking is best-effort.</p></article>
                <article><div className="pres-trust-icon"><Activity size={19} /></div><small>PROCESS ISOLATION</small><h3>Bounded integrations</h3><p>Bandit and mypy use fixed subprocess arguments, shell=False and time limits. Type issues are separate from vulnerabilities.</p></article>
              </div>
              <div className="pres-limit-banner"><ShieldAlert size={20} /><div><strong>Static analysis is evidence, not proof.</strong><p>The custom rules are focused heuristics, not full interprocedural data-flow analysis. False positives and false negatives are possible. Review context and test every proposed fix.</p></div></div>
              <div className="pres-finish-row"><div><p className="pres-eyebrow"><span /> SENTINEL SECURITY ANALYZER / v0.8.2</p><h3>Inspect. Understand. Improve.</h3><p>Open the dashboard to explore the live scan and its full report.</p></div><button className="pres-primary-button" type="button" onClick={closePresentation}>Return to Sentinel <ArrowRight size={16} /></button></div>
            </section>
          )}
        </main>

        {aiConsentOpen && (
          <div className="pres-consent-backdrop" role="presentation">
            <section className="pres-consent-dialog" role="dialog" aria-modal="true" aria-labelledby="pres-consent-title">
              <div className="pres-ai-avatar"><LockKeyhole size={19} /></div>
              <h2 id="pres-consent-title">Send scan summary request to NVIDIA?</h2>
              <p>Only the scan counts and a compact, masked summary of up to three highest-priority findings will be sent to NVIDIA Nemotron. Original source files, source evidence, API keys and environment variables are not sent.</p>
              <p className="pres-consent-warning">Redaction is best-effort. Do not send personal data or credentials. The AI response is advisory and must be reviewed.</p>
              <div className="pres-consent-actions">
                <button className="pres-outline-button" type="button" onClick={() => setAiConsentOpen(false)}>Cancel</button>
                <button className="pres-primary-button" type="button" onClick={() => { setAiConsentOpen(false); submitAiSummary(true); }}>Send to NVIDIA</button>
              </div>
            </section>
          </div>
        )}

        <footer className="pres-footer">
          <button className="pres-nav-button" type="button" onClick={() => goTo(slide - 1)} disabled={slide === 0}><ChevronLeft size={17} /><span>Previous</span></button>
          <div className="pres-progress-wrap"><div className="pres-progress-track"><i style={{ width: `${progress}%` }} /></div><div className="pres-progress-dots">{PRESENTATION_SLIDES.map((item, index) => <button key={item.title} className={index === slide ? 'is-active' : index < slide ? 'is-complete' : ''} type="button" onClick={() => goTo(index)} aria-label={`Go to slide ${index + 1}`} aria-current={index === slide ? 'step' : undefined} />)}</div></div>
          <span className="pres-slide-count">{String(slide + 1).padStart(2, '0')} / {String(PRESENTATION_SLIDES.length).padStart(2, '0')}</span>
          <button className="pres-nav-button pres-nav-next" type="button" onClick={() => goTo(slide + 1)} disabled={slide === PRESENTATION_SLIDES.length - 1}><span>Next</span><ChevronRight size={17} /></button>
        </footer>
      </div>
    </section>
  );
}
