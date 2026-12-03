import { useEffect, useMemo, useState } from 'react';
import QRCode from 'qrcode';
import {
  Wifi, ShieldCheck, House, Smartphone, Users, Link2, QrCode,
  Copy, Plus, ArrowUpRight, Check, LockKeyhole, CircleHelp,
  Signal, Power, Menu, X, Globe2, Info, Laptop, ChevronRight
} from 'lucide-react';

const BRAND = 'ONEWIFI Private';

function App() {
  const [mode, setMode] = useState('home');
  const [mobileNav, setMobileNav] = useState(false);
  const [invitePassword, setInvitePassword] = useState('');
  const [invite, setInvite] = useState(null);
  const [qr, setQr] = useState('');
  const [copied, setCopied] = useState(false);
  const [joinCode, setJoinCode] = useState('');
  const [joinPassword, setJoinPassword] = useState('');
  const [joinMessage, setJoinMessage] = useState('');
  const [gatewayReady, setGatewayReady] = useState(false);

  const inviteUrl = useMemo(() => invite ? `${window.location.origin}/#/join?code=${invite.code}` : '', [invite]);

  useEffect(() => {
    if (!inviteUrl) { setQr(''); return; }
    QRCode.toDataURL(inviteUrl, { width: 220, margin: 1, color: { dark: '#092238', light: '#ffffff' } })
      .then(setQr).catch(() => setQr(''));
  }, [inviteUrl]);

  useEffect(() => {
    const hash = window.location.hash;
    if (hash.startsWith('#/join')) {
      const params = new URLSearchParams(hash.split('?')[1] || '');
      setJoinCode(params.get('code') || '');
      setMode('remote');
    }
  }, []);

  async function createInvite(event) {
    event.preventDefault();
    if (invitePassword.trim().length < 6) return;
    const bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    const code = Array.from(bytes, b => (b % 36).toString(36)).join('').toUpperCase();
    setInvite({ code, password: invitePassword, createdAt: new Date().toISOString() });
    setCopied(false);
  }

  async function copyInvite() {
    try {
      await navigator.clipboard.writeText(inviteUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  function joinDemo(event) {
    event.preventDefault();
    setJoinMessage('This is the interface preview. Invitation verification and the encrypted VPN connection will be enabled after the secure backend and Android networking engine are built.');
  }

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><Wifi size={22} strokeWidth={2.4} /></div>
          <div><strong>ONEWIFI</strong><span>PRIVATE</span></div>
          <button className="icon-button close-nav" onClick={() => setMobileNav(false)} aria-label="Close menu"><X size={19}/></button>
        </div>
        <div className="workspace-label">PRIVATE NETWORK</div>
        <button className={`nav-item ${mode === 'home' ? 'active' : ''}`} onClick={() => {setMode('home');setMobileNav(false);}}>
          <House size={18}/> Home mode
        </button>
        <button className={`nav-item ${mode === 'remote' ? 'active' : ''}`} onClick={() => {setMode('remote');setMobileNav(false);}}>
          <Smartphone size={18}/> Remote mode
        </button>
        <div className="sidebar-divider"/>
        <div className="workspace-label">YOUR NETWORK</div>
        <div className="network-mini"><span className="mini-dot"/><div><strong>Family network</strong><small>Private access</small></div></div>
        <div className="sidebar-bottom">
          <div className="secure-note"><ShieldCheck size={17}/><span>Designed for private, encrypted connections.</span></div>
          <div className="profile"><div className="avatar">O</div><div><strong>Network owner</strong><small>Personal workspace</small></div><ChevronRight size={16}/></div>
        </div>
      </aside>

      {mobileNav && <button className="scrim" onClick={() => setMobileNav(false)} aria-label="Close navigation"/>}
      <main className="main-content">
        <header className="topbar">
          <button className="icon-button menu-button" onClick={() => setMobileNav(true)} aria-label="Open menu"><Menu size={21}/></button>
          <div className="breadcrumb">Workspace <ChevronRight size={14}/> <strong>{mode === 'home' ? 'Home mode' : 'Remote mode'}</strong></div>
          <div className="topbar-right"><span className="private-pill"><LockKeyhole size={13}/> PRIVATE</span><div className="top-avatar">O</div></div>
        </header>

        {mode === 'home' ? (
          <div className="page-wrap">
            <section className="welcome-row">
              <div><div className="eyebrow">YOUR PRIVATE NETWORK</div><h1>Welcome to ONEWIFI.</h1><p>One connection. Wherever life takes you.</p></div>
              <div className="mode-chip"><span className="pulse-dot"/> Home mode selected</div>
            </section>

            <section className="status-card">
              <div className="status-icon"><Wifi size={25}/></div>
              <div className="status-copy"><span className="muted-label">HOME GATEWAY</span><h2>{gatewayReady ? 'Setup checklist acknowledged' : 'Not configured yet'}</h2><p>Your home phone will act as the secure gateway for invited family devices.</p></div>
              <span className="status-badge"><span/> {gatewayReady ? 'Setup in progress' : 'Not connected'}</span>
            </section>

            <div className="section-heading"><div><h2>Get your home gateway ready</h2><p>These are the steps to prepare the phone that stays at home.</p></div><span className="step-count">3 STEPS</span></div>
            <section className="setup-grid">
              <article className="setup-card"><div className="card-top"><div className="step-icon"><Wifi size={20}/></div><span>01</span></div><h3>Connect to home WiFi</h3><p>Keep the home Android phone connected to your trusted router and plugged into power.</p><div className="card-foot"><span className="pending-dot"/> Waiting for device setup</div></article>
              <article className="setup-card"><div className="card-top"><div className="step-icon"><ShieldCheck size={20}/></div><span>02</span></div><h3>Enable gateway service</h3><p>The native Android app will securely manage the VPN tunnel and gateway permissions.</p><div className="card-foot"><span className="pending-dot"/> Android app required</div></article>
              <article className="setup-card"><div className="card-top"><div className="step-icon"><Users size={20}/></div><span>03</span></div><h3>Invite your family</h3><p>Create a private invitation for a family member to join from another location.</p><div className="card-foot"><span className="pending-dot"/> Invitation preview available</div></article>
            </section>

            <section className="invite-section">
              <div className="invite-intro"><div className="invite-icon"><Link2 size={20}/></div><div><h2>Invite a family member</h2><p>Share a private invitation link or QR code. Keep the password separate from the link.</p></div></div>
              {!invite ? (
                <form className="invite-form" onSubmit={createInvite}>
                  <label htmlFor="invite-password">Invitation password</label>
                  <div className="input-row"><div className="input-wrap"><LockKeyhole size={17}/><input id="invite-password" type="password" minLength="6" value={invitePassword} onChange={e=>setInvitePassword(e.target.value)} placeholder="Create a password (at least 6 characters)" required/></div><button className="primary-button" type="submit"><Plus size={17}/> Create invitation</button></div>
                  <small className="field-hint">Preview only: this password stays in this browser and is not sent to a server.</small>
                </form>
              ) : (
                <div className="invite-result">
                  <div className="invite-details"><div className="success-line"><Check size={16}/> Invitation preview created</div><label>INVITATION CODE</label><div className="code-display">{invite.code}</div><label>SHAREABLE LINK</label><div className="share-link"><span>{inviteUrl}</span><button className="secondary-button" onClick={copyInvite}><Copy size={15}/>{copied?'Copied':'Copy link'}</button></div><div className="password-reminder"><LockKeyhole size={15}/> Share the password separately with your family member.</div><button className="text-button" onClick={()=>{setInvite(null);setInvitePassword('');}}>Close invitation preview</button></div>
                  <div className="qr-panel">{qr ? <img src={qr} alt="Invitation QR code"/> : <div className="qr-placeholder"><QrCode size={32}/></div>}<strong>Scan to open invite</strong><small>QR code contains the invitation link only.</small></div>
                </div>
              )}
            </section>
            <div className="notice"><Info size={17}/><p><strong>Prototype notice:</strong> This dashboard is the first interface stage. It does not yet create a real VPN tunnel or share internet access. The secure backend and native Android gateway are still to be implemented.</p></div>
          </div>
        ) : (
          <div className="page-wrap remote-wrap">
            <section className="welcome-row"><div><div className="eyebrow">JOIN YOUR FAMILY NETWORK</div><h1>Connect from anywhere.</h1><p>Use an invitation from your home network owner to get started.</p></div><div className="mode-chip remote-chip"><Smartphone size={15}/> Remote mode selected</div></section>
            <section className="remote-card">
              <div className="remote-visual"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="remote-visual-icon"><Globe2 size={36}/></div><div className="visual-caption"><span className="pulse-dot"/> PRIVATE FAMILY NETWORK</div></div>
              <div className="remote-form-area"><div className="eyebrow">MEMBER ACCESS</div><h2>Join your network</h2><p>Enter the invitation details shared by your home network owner.</p>
                <form className="join-form" onSubmit={joinDemo}><label htmlFor="invite-code">Invitation code or link</label><div className="input-wrap"><Link2 size={17}/><input id="invite-code" value={joinCode} onChange={e=>setJoinCode(e.target.value)} placeholder="Paste your invitation code or link" required/></div><label htmlFor="join-password">Invitation password</label><div className="input-wrap"><LockKeyhole size={17}/><input id="join-password" type="password" value={joinPassword} onChange={e=>setJoinPassword(e.target.value)} placeholder="Enter the password" required/></div><button className="primary-button full-button" type="submit">Continue securely <ArrowUpRight size={17}/></button></form>
                {joinMessage && <div className="inline-notice"><Info size={16}/>{joinMessage}</div>}
                <div className="join-security"><ShieldCheck size={16}/> Your connection will be encrypted when the VPN engine is available.</div>
              </div>
            </section>
            <div className="notice"><Info size={17}/><p><strong>Connection not active:</strong> This is an onboarding preview only. You still need an initial internet connection on the remote phone. A real connection requires the Android VPN service and home gateway to be installed and running.</p></div>
          </div>
        )}
        <footer className="footer"><span>© 2026 ONEWIFI Private</span><span><ShieldCheck size={14}/> Built for trusted family access</span></footer>
      </main>
    </div>
  );
}

export default App;