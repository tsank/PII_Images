import { useRef, useState } from 'react'
import { ArrowRight, Check, CircleAlert, FileImage, LockKeyhole, Play, ShieldCheck, Upload, X, ZoomIn } from 'lucide-react'
import { analyzeImage } from './api/privacyproof'
import type { AnalyzeMode, AnalyzeResponse } from './api/types'
import './styles/app.css'

const stages = ['Discovery', 'Fusion', 'Decision', 'Sanitization', 'Blind Verification', 'Coverage', 'Utility', 'Critic', 'Attack', 'Closure']

function statusLabel(value: unknown, fallback = 'N/A') { return value === null || value === undefined ? fallback : String(value).replaceAll('_', ' ') }

function App() {
  const inputRef = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [mode, setMode] = useState<AnalyzeMode>('protected')
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function runAnalysis() {
    if (!file) { setError('Choose an image before running analysis.'); return }
    setBusy(true); setError('')
    try { setResult(await analyzeImage(file, mode)) } catch (reason) { setError(reason instanceof Error ? reason.message : 'The analysis service could not complete the request.') }
    finally { setBusy(false) }
  }

  return <div className="app-shell">
    <header className="topbar">
      <div className="brand"><div className="brand-mark"><ShieldCheck size={20} /></div><div><strong>PrivacyProof AI</strong><span>Cost-aware privacy closure for images</span></div></div>
      <div className="topbar-status"><span className="status-dot" /> Local demo workspace <span className="version">v0.1</span></div>
    </header>
    <main className="page">
      <section className="intro"><div><p className="eyebrow">ENTERPRISE IMAGE REVIEW</p><h1>Make privacy decisions<br /><em>you can explain.</em></h1><p className="lede">Trace sensitive findings from discovery to closure while keeping the business context intact.</p></div><div className="intro-note"><LockKeyhole size={18} /><span>Evidence-first processing<br /><b>Originals remain immutable</b></span></div></section>
      <section className="control-bar panel">
        <button className="upload-button" onClick={() => inputRef.current?.click()}><Upload size={18} /> {file ? 'Replace image' : 'Upload image'}</button>
        <input ref={inputRef} hidden type="file" accept="image/png,image/jpeg,image/webp" onChange={event => { setFile(event.target.files?.[0] ?? null); setResult(null); setError('') }} />
        <div className="selected-file">{file ? <><FileImage size={17} /><span>{file.name}<small>{Math.round(file.size / 1024)} KB</small></span><button aria-label="Remove image" onClick={() => setFile(null)}><X size={16} /></button></> : <span className="muted">PNG, JPEG, or WebP up to 12 MB</span>}</div>
        <div className="mode-switch"><span>Execution mode</span><button className={mode === 'base' ? 'active' : ''} onClick={() => setMode('base')}>Base</button><button className={mode === 'protected' ? 'active protected' : ''} onClick={() => setMode('protected')}><ShieldCheck size={14} /> Protected</button></div>
        <button className="run-button" disabled={busy || !file} onClick={runAnalysis}>{busy ? 'Running...' : 'Run analysis'} <Play size={15} fill="currentColor" /></button>
      </section>
      {error && <div className="error-banner"><CircleAlert size={18} /><span>{error}</span></div>}
      {!result && !busy && <section className="empty-state"><div className="empty-icon"><FileImage size={34} /></div><h2>Start with an enterprise image</h2><p>Upload an expense review, badge, or office scene to inspect its privacy surface.</p><button onClick={() => inputRef.current?.click()}>Choose an image <ArrowRight size={16} /></button></section>}
      {busy && <section className="loading-state panel"><div className="spinner" /><div><strong>Running {mode === 'protected' ? 'PrivacyProof' : 'baseline'} analysis</strong><p>Tracing evidence through the local pipeline...</p></div></section>}
      {result && <ResultView result={result} />}
    </main>
  </div>
}

function ResultView({ result }: { result: AnalyzeResponse }) {
  const [lightbox, setLightbox] = useState<string | null>(null)
  const imageBase = import.meta.env.VITE_API_BASE_URL ?? ''
  const closure = result.closure.status ?? 'N/A'
  const decisionsByFinding = new Map(result.decisions.map(item => [String(item.finding_id ?? ''), item]))
  const assurance = result.capability_assurance ?? result.assurance ?? (Array.isArray(result.privacyproof?.capability_assessment_summary) ? result.privacyproof.capability_assessment_summary as Array<Record<string, unknown>> : [])
  const releaseDecision = result.release_decision ?? (closure === 'BLOCKED' ? 'DENIED' : 'NOT_EVALUATED')
  const certificateStatus = result.certificate_status ?? 'NOT_ISSUED'
  const capabilityEnvelope = result.capability_envelope ?? String(result.privacyproof?.capability_envelope ?? 'NOT_EVALUATED')
  const releaseReasonCodes = Array.isArray(result.release_reason_codes) ? result.release_reason_codes : (Array.isArray(result.privacyproof?.release_reason_codes) ? result.privacyproof.release_reason_codes as string[] : [])
  const closureIterations = Array.isArray(result.closure.iterations) ? result.closure.iterations : []
  return <div className="results">
    <section className="metrics-grid">{[['PII findings', result.findings.length], ['Protected', result.decisions.filter(item => item.action === 'PROTECT').length], ['Blind residuals', result.verification.residual_count], ['Known-finding coverage', result.verification.known_finding_coverage == null ? 'N/A' : `${Math.round(result.verification.known_finding_coverage * 100)}%`], ['Utility', result.verification.utility_score == null ? 'N/A' : `${Math.round(result.verification.utility_score * 100)}%`], ['Closure', statusLabel(closure)]].map(([label, value]) => <div className="metric" key={String(label)}><span>{label}</span><strong>{String(value)}</strong></div>)}</section>
    <section className={`release-status panel ${releaseDecision === 'APPROVED' ? 'approved' : 'denied'}`}><div><p className="eyebrow">RELEASE DECISION</p><h2>{statusLabel(releaseDecision)}</h2><p>Privacy Closure: <strong>{statusLabel(closure)}</strong> · PrivacyProof: <strong>{statusLabel(certificateStatus)}</strong> · Capability Envelope: <strong>{statusLabel(capabilityEnvelope)}</strong></p>{releaseReasonCodes.length > 0 && <small>{releaseReasonCodes.join(' · ')}</small>}</div>{result.sanitized_download_url && releaseDecision === 'APPROVED' && certificateStatus === 'ISSUED' && <a className="download-button" href={`${imageBase}${result.sanitized_download_url}`} download>Download approved artifact</a>}</section>
    <section className="comparison panel"><div className="section-heading"><div><p className="eyebrow">ARTIFACT COMPARISON</p><h2>{result.mode === 'base' ? 'Baseline output' : 'Original vs sanitized'}</h2></div><span className={`pill ${closure === 'ACHIEVED' ? 'good' : 'warn'}`}>{closure === 'ACHIEVED' ? <Check size={14} /> : null}{statusLabel(closure)}</span></div><div className="image-grid"><figure><button className="image-frame image-button" onClick={() => setLightbox(`${imageBase}${result.original_image_url}`)} aria-label="Enlarge original artifact"><img src={`${imageBase}${result.original_image_url}`} alt="Original uploaded artifact" /><span><ZoomIn size={16} /></span></button><figcaption><span>I0</span> Original artifact</figcaption></figure><div className="compare-arrow"><ArrowRight size={18} /></div><figure><div className="image-frame sanitized">{result.sanitized_image_url ? <button className="image-button" onClick={() => setLightbox(`${imageBase}${result.sanitized_image_url}`)} aria-label="Enlarge sanitized artifact"><img src={`${imageBase}${result.sanitized_image_url}`} alt="Sanitized artifact" /><span><ZoomIn size={16} /></span></button> : <div className="not-available">No sanitized artifact<br /><small>Base mode</small></div>}</div><figcaption><span>I1</span> {result.sanitized_image_url ? 'Sanitized artifact' : 'Baseline output'}</figcaption></figure></div></section>
    <div className="two-col"><Panel title="Verification" eyebrow="INDEPENDENT CHECKS"><div className="verification-list"><InfoRow label="Status" value={statusLabel(result.verification.status)} tone={result.verification.status === 'verified_clean' ? 'good' : 'warn'} /><InfoRow label="Blind residuals" value={result.verification.residual_count} /><InfoRow label="Hard-zero residuals" value={result.verification.hard_zero_residual_count} /><InfoRow label="Known-finding coverage" value={result.verification.known_finding_coverage == null ? 'N/A' : `${Math.round(result.verification.known_finding_coverage * 100)}%`} /><InfoRow label="Utility recoverability" value={result.verification.utility_score == null ? 'N/A' : `${Math.round(result.verification.utility_score * 100)}%`} />{(result.verification.residuals ?? []).map((item, index) => <InfoRow key={index} label={`${String(item.category ?? 'UNKNOWN')} residual (${String(item.verifier_source ?? 'verifier')})`} value={`region ${item.bbox ? 'localized' : 'unlocalized'} · hard-zero: ${item.hard_zero ? 'yes' : 'no'}`} tone="warn" />)}</div></Panel></div>
    <Panel title="Assurance Coverage" eyebrow="CAPABILITY ASSURANCE"><div className="assurance-grid">{assurance.length ? assurance.map((item, index) => <InfoRow key={index} label={String(item.capability ?? 'unknown')} value={String(item.status ?? 'UNKNOWN')} tone={item.status === 'AVAILABLE' ? 'good' : 'warn'} />) : <p className="assurance-note">Assurance capability data unavailable</p>}</div>{result.escalation_required && <p className="assurance-note">Selective multimodal escalation: {(result.escalation_reasons ?? []).join(', ')}</p>}</Panel>
      <div className="two-col"><Panel title="Findings & decisions" eyebrow="EVIDENCE REGISTER"><div className="finding-table"><div className="table-head"><span>Category</span><span>Source / occurrence</span><span>Decision / localization</span></div>{result.findings.length ? result.findings.slice(0, 12).map((finding, index) => { const decision = decisionsByFinding.get(String(finding.id ?? finding.finding_id ?? '')); const localized = Array.isArray(finding.bbox) && finding.bbox.length === 4; return <div className="table-row" key={index}><strong>{String(finding.category ?? 'UNKNOWN')}</strong><span>{String(finding.detector_name ?? finding.source ?? 'deterministic')}<small> occurrence {index + 1}</small></span><span className={`decision ${String(decision?.action ?? 'PROTECT_UNLOCALIZED').toLowerCase()}`}>{String(decision?.action ?? 'PROTECT_UNLOCALIZED')}<small>{localized ? 'localized' : 'unlocalized'}</small></span></div> }) : <div className="table-empty">No findings returned</div>}</div></Panel><Panel title="Critic balance" eyebrow="BIDIRECTIONAL REVIEW"><div className="critic-columns"><div className="critic-stat under"><span>Under-redaction</span><strong>{result.critic.under_redaction_count ?? 'N/A'}</strong><small>Privacy exposure</small></div><div className="critic-stat over"><span>Over-redaction</span><strong>{result.critic.over_redaction_count ?? 'N/A'}</strong><small>Utility impact</small></div></div><div className="attack-summary"><span>Adversarial attacks</span><strong>{result.attacks.successful ?? 'N/A'} <small>/ {result.attacks.attempted ?? 'N/A'} successful</small></strong></div></Panel></div>
    <div className="two-col"><Panel title="Closure history" eyebrow="PRIVACY CLOSURE"><div className="closure-card"><div className={`closure-symbol ${closure === 'ACHIEVED' ? 'good' : 'warn'}`}>{closure === 'ACHIEVED' ? <Check size={24} /> : <CircleAlert size={24} />}</div><div><strong>{statusLabel(closure)}</strong><p>{closureIterations.length ? `${closureIterations.length} recorded iteration(s)` : 'No remediation iterations'}</p></div></div></Panel><Panel title="Artifact lineage" eyebrow="IMMUTABLE TRACE"><div className="lineage">{result.lineage.map((item, index) => <div className="lineage-item" key={index}><span className="lineage-node">I{index}</span><div><strong>{String(item.stage ?? 'artifact')}</strong><small>{String(item.hash ?? 'hash unavailable')} · {String(item.reason ?? '')}</small></div>{index < result.lineage.length - 1 && <ArrowRight size={15} className="lineage-arrow" />}</div>)}</div></Panel></div>
    {lightbox && <div className="lightbox" role="dialog" aria-modal="true" onClick={() => setLightbox(null)}><button aria-label="Close enlarged image" onClick={() => setLightbox(null)}><X size={20} /></button><img src={lightbox} alt="Enlarged artifact" onClick={event => event.stopPropagation()} /></div>}
  </div>
}

function Panel({ title, eyebrow, children }: { title: string; eyebrow: string; children: React.ReactNode }) { return <section className="panel data-panel"><div className="section-heading compact"><div><p className="eyebrow">{eyebrow}</p><h2>{title}</h2></div></div>{children}</section> }
function InfoRow({ label, value, tone }: { label: string; value: unknown; tone?: string }) { return <div className="info-row"><span>{label}</span><strong className={tone ?? ''}>{String(value)}</strong></div> }

export default App
