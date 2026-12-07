import React, { useEffect, useMemo, useState } from 'react';
import { Wifi, ShieldCheck, House, Smartphone, Users, Link2, QrCode, Copy, Plus, LockKeyhole, Info, Globe2, Menu, X, Check, RefreshCw, Trash2, Crown } from 'lucide-react';

export default function App() {
  const [mode, setMode] = useState('home');
  const [menuOpen, setMenuOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [ownerKey, setOwnerKey] = useState('');
  const [invite, setInvite] = useState(null);
  const [qr, setQr] = useState('');
  const [copied, setCopied] = useState(false);
  const [joinCode, setJoinCode] = useState('');
  const [message, setMessage] = useState('');
  const [appError, setAppError] = useState('');
  const [devices, setDevices] = useState([]);
  const [devicesLoading, setDevicesLoading] = useState(false);
  const [deviceAction, setDeviceAction] = useState('');

  const inviteUrl = useMemo(() => invite ? 'https://product-import-website.vercel.app/#/join?code=' + encodeURIComponent(invite.code) : '', [invite]);

  useEffect(() => {
    try {
      const savedOwnerKey = window.sessionStorage.getItem('onewifi_owner_key');
      if (savedOwnerKey) setOwnerKey(savedOwnerKey);
    } catch {}
  }, []);

  function lockOwnerSession() {
    try { window.sessionStorage.removeItem('onewifi_owner_key'); } catch {}
    setOwnerKey('');
    setDevices([]);
    setInvite(null);
    setPassword('');
    setMessage('Owner session locked. Enter your owner access key again to manage the network.');
  }

  useEffect(() => {
    if (!inviteUrl) { setQr(''); return; }
    let active = true;
    import('qrcode').then(mod => (mod.default || mod).toDataURL(inviteUrl, { width: 220, margin: 1 }))
      .then(data => { if (active) setQr(data); })
      .catch(() => { if (active) setQr(''); });
    return () => { active = false; };
  }, [inviteUrl]);

  useEffect(() => {
    try {
      if (window.location.hash.startsWith('#/join')) {
        const query = new URLSearchParams(window.location.hash.split('?')[1] || '');
        setJoinCode(query.get('code') || '');
        setMode('remote');
      }
    } catch (e) { setAppError('The invitation link could not be read.'); }
  }, []);

  async function createInvite(e) {
    e.preventDefault();
    setMessage('');
    if (password.length < 8 || !ownerKey) return;
    try {
      const response = await fetch('/api/invitations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + ownerKey },
        body: JSON.stringify({ password })
      });
      const data = await response.json();
      if (!response.ok) {
        if (response.status === 401) { try { window.sessionStorage.removeItem('onewifi_owner_key'); } catch {} setOwnerKey(''); }
        throw new Error(data.error || 'Could not create invitation.');
      }
      try { window.sessionStorage.setItem('onewifi_owner_key', ownerKey); } catch {}
      setInvite({ code: data.code, expiresAt: data.expiresAt });
    } catch (error) {
      setMessage(error.message || 'Invitation creation failed.');
    }
  }

  async function copyLink() {
    try { await navigator.clipboard.writeText(inviteUrl); setCopied(true); }
    catch { setCopied(false); setMessage('Copy was blocked by your browser. Select and copy the link manually.'); }
  }

  async function join(e) {
    e.preventDefault();
    setMessage('');
    let code = joinCode.trim();
    if (code.includes('/')) {
      try {
        const url = new URL(code);
        const hashQuery = url.hash.includes('?') ? url.hash.split('?').slice(1).join('?') : '';
        code = url.searchParams.get('code') || new URLSearchParams(hashQuery).get('code') || '';
      } catch {}
    }
    if (!code || code.length > 128) {
      setMessage('Enter a valid ONEWIFI invitation link or code.');
      return;
    }
    setJoinCode(code);
    setMessage('Continue on the ONEWIFI Android app. Invitation verification is disabled in the browser so your one-use invitation is not consumed before this phone registers.');
  }

  function openAndroidApp() {
    let code = joinCode.trim();
    if (code.includes('/')) {
      try {
        const url = new URL(code);
        const hashQuery = url.hash.includes('?') ? url.hash.split('?').slice(1).join('?') : '';
        code = url.searchParams.get('code') || new URLSearchParams(hashQuery).get('code') || '';
      } catch {}
    }
    if (!code) {
      setMessage('Open the invitation link first, or paste its invitation code.');
      return;
    }
    window.location.href = 'onewifi://join?code=' + encodeURIComponent(code);
    setMessage('If ONEWIFI is installed, Android should open it. Otherwise install the ONEWIFI Android app and open the invitation link again.');
  }

  async function loadDevices(e) {
    if (e) e.preventDefault();
    setDevicesLoading(true);
    setMessage('');
    try {
      const response = await fetch('/api/devices', { headers: { 'Authorization': 'Bearer ' + ownerKey } });
      const data = await response.json();
      if (!response.ok) {
        if (response.status === 401) { try { window.sessionStorage.removeItem('onewifi_owner_key'); } catch {} setOwnerKey(''); }
        throw new Error(data.error || 'Could not load registered devices.');
      }
      try { window.sessionStorage.setItem('onewifi_owner_key', ownerKey); } catch {}
      setDevices(data.devices || []);
    } catch (error) {
      setMessage(error.message || 'Could not load registered devices.');
    } finally {
      setDevicesLoading(false);
    }
  }

  async function approveDevice(deviceId) {
    setDeviceAction(deviceId);
    setMessage('');
    try {
      const response = await fetch('/api/devices/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + ownerKey },
        body: JSON.stringify({ deviceId })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not approve this device.');
      await loadDevices();
      setMessage('Device approved. It can now send authenticated heartbeats; VPN access is still inactive.');
    } catch (error) {
      setMessage(error.message || 'Could not approve this device.');
    } finally {
      setDeviceAction('');
    }
  }

  async function selectGateway(deviceId) {
    setDeviceAction(deviceId);
    setMessage('');
    try {
      const response = await fetch('/api/devices/gateway', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + ownerKey },
        body: JSON.stringify({ deviceId })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not select the gateway.');
      await loadDevices();
      setMessage('Home gateway selection saved. The Android gateway is not connected or VPN-ready yet.');
    } catch (error) {
      setMessage(error.message || 'Could not select the home gateway.');
    } finally {
      setDeviceAction('');
    }
  }

  async function revokeDevice(deviceId) {
    if (!window.confirm('Revoke this device’s access? This cannot be undone.')) return;
    setDeviceAction(deviceId);
    setMessage('');
    try {
      const response = await fetch('/api/devices/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + ownerKey },
        body: JSON.stringify({ deviceId })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not revoke this device.');
      await loadDevices();
      setMessage('Device access revoked.');
    } catch (error) {
      setMessage(error.message || 'Could not revoke this device.');
    } finally {
      setDeviceAction('');
    }
  }

  return <div className="app-shell">
    <aside className={'sidebar ' + (menuOpen ? 'sidebar-open' : '')}>
      <div className="brand"><div className="brand-mark"><Wifi size={22}/></div><div><strong>ONEWIFI</strong><span>PRIVATE</span></div><button className="icon-button close-nav" onClick={()=>setMenuOpen(false)}><X/></button></div>
      <div className="workspace-label">PRIVATE NETWORK</div>
      <button className={'nav-item ' + (mode==='home'?'active':'')} onClick={()=>{setMode('home');setMenuOpen(false);}}><House size={18}/> Home mode</button>
      <button className={'nav-item ' + (mode==='remote'?'active':'')} onClick={()=>{setMode('remote');setMenuOpen(false);}}><Smartphone size={18}/> Remote mode</button>
      <div className="sidebar-divider"/>
      <div className="workspace-label">YOUR NETWORK</div>
      <div className="network-mini"><span className="mini-dot"/><div><strong>Family network</strong><small>Private access</small></div></div>
      <div className="sidebar-bottom"><div className="secure-note"><ShieldCheck size={17}/><span>Designed for private, encrypted connections.</span></div><div className="profile"><div className="avatar">O</div><div><strong>Network owner</strong><small>Personal workspace</small></div></div></div>
    </aside>
    {menuOpen && <button className="scrim" onClick={()=>setMenuOpen(false)} aria-label="Close menu"/>}
    <main className="main-content">
      <header className="topbar"><button className="icon-button menu-button" onClick={()=>setMenuOpen(true)}><Menu/></button><div className="breadcrumb">Workspace　›　<strong>{mode==='home'?'Home mode':'Remote mode'}</strong></div><div className="topbar-right"><span className="private-pill"><LockKeyhole size={13}/> PRIVATE</span><div className="top-avatar">O</div></div></header>
      {appError && <div className="notice"><Info size={17}/><p>{appError}</p></div>}
      {mode==='home' ? <div className="page-wrap">
        <section className="welcome-row"><div><div className="eyebrow">YOUR PRIVATE NETWORK</div><h1>Welcome to ONEWIFI.</h1><p>One connection. Wherever life takes you.</p></div><div className="mode-chip"><span className="pulse-dot"/> Home mode selected</div></section>
        <section className="status-card"><div className="status-icon"><Wifi size={25}/></div><div className="status-copy"><span className="muted-label">HOME GATEWAY</span><h2>Not configured yet</h2><p>Your home Android phone will act as the secure gateway for invited family devices.</p></div><span className="status-badge">● Not connected</span></section>
        <div className="section-heading"><div><h2>Get your home gateway ready</h2><p>Prepare the phone that will stay connected at home.</p></div><span className="step-count">3 STEPS</span></div>
        <section className="setup-grid">
          <article className="setup-card"><div className="card-top"><div className="step-icon"><Wifi/></div><span>01</span></div><h3>Connect to home WiFi</h3><p>Keep the home Android phone connected to your trusted router and plugged into power.</p><div className="card-foot">Waiting for device setup</div></article>
          <article className="setup-card"><div className="card-top"><div className="step-icon"><ShieldCheck/></div><span>02</span></div><h3>Enable gateway service</h3><p>The Android app will manage the VPN tunnel and required gateway permissions.</p><div className="card-foot">Android app required</div></article>
          <article className="setup-card"><div className="card-top"><div className="step-icon"><Users/></div><span>03</span></div><h3>Invite your family</h3><p>Create a private invitation for a family member joining from another location.</p><div className="card-foot">Invitation preview available</div></article>
        </section>
        <section className="invite-section"><div className="invite-intro"><div className="invite-icon"><Link2/></div><div><h2>Invite a family member</h2><p>Share an invitation link or QR code. Send the password separately.</p></div></div>
          {!invite ? <form className="invite-form" onSubmit={createInvite}>{!ownerKey ? <><label htmlFor="owner-key">Owner sign-in (once per browser session)</label><div className="input-wrap"><LockKeyhole size={17}/><input id="owner-key" type="password" value={ownerKey} onChange={e=>setOwnerKey(e.target.value)} placeholder="Enter your private owner access key" required/></div></> : <div className="device-footnote"><ShieldCheck size={14}/> Owner session active for this browser tab. <button type="button" className="text-button" onClick={lockOwnerSession}>Lock session</button></div>}<label htmlFor="invite-password">Invitation password (minimum 8 characters)</label><div className="input-row"><div className="input-wrap"><LockKeyhole size={17}/><input id="invite-password" type="password" minLength="8" value={password} onChange={e=>setPassword(e.target.value)} placeholder="Create a strong invitation password" required/></div><button className="primary-button" type="submit"><Plus size={17}/> Create invitation</button></div><small className="field-hint">The owner key is sent only to the server API. Invitation passwords are stored as scrypt hashes.</small></form> :
          <div className="invite-result"><div className="invite-details"><div className="success-line"><Check size={16}/> Secure invitation created</div><label>INVITATION CODE</label><div className="code-display">{invite.code}</div><label>SHAREABLE LINK</label><div className="share-link"><span>{inviteUrl}</span><button type="button" className="secondary-button" onClick={copyLink}><Copy size={15}/>{copied?'Copied':'Copy link'}</button></div><div className="password-reminder"><LockKeyhole size={15}/> Share the password separately. Invitation expires after 48 hours.</div><button type="button" className="text-button" onClick={()=>{setInvite(null);setPassword('');}}>Close invitation preview</button></div><div className="qr-panel">{qr?<img src={qr} alt="Invitation QR code"/>:<div className="qr-placeholder"><QrCode size={32}/></div>}<strong>Scan to open invite</strong><small>QR contains the invitation link only.</small></div></div>}
        </section>
        <section className="devices-section">
          <div className="devices-heading"><div><h2>Family devices</h2><p>Manage registered devices and choose which phone is intended to be your home gateway.</p></div><span className="device-count">{devices.length} DEVICE{devices.length===1?'':'S'}</span></div>
          <form className="device-access-form" onSubmit={loadDevices}>{!ownerKey && <div className="input-wrap"><LockKeyhole size={17}/><input type="password" value={ownerKey} onChange={e=>setOwnerKey(e.target.value)} placeholder="Enter owner access key to manage devices" required/></div>}<button className="secondary-button" type="submit" disabled={devicesLoading}><RefreshCw size={14}/>{devicesLoading?'Loading…':'Load devices'}</button>{ownerKey && <button type="button" className="text-button" onClick={lockOwnerSession}>Lock owner session</button>}</form>
          {devices.length>0 ? <div className="device-list">{devices.map(device=><article className="device-row" key={device.id}><div className="device-avatar"><Smartphone size={19}/></div><div className="device-main"><strong>{device.device_name}</strong><small>{device.device_type} · Added {new Date(device.created_at).toLocaleDateString()}</small><div className="device-tags"><span className={'device-status '+String(device.status).toLowerCase()}>{device.status}</span>{device.is_home_gateway&&<span className="gateway-tag"><Crown size={11}/> Home gateway selected</span>}
                {device.connection_status&&<span className={'device-status '+(device.connection_status==='online'?'active':'')}>{device.connection_status}</span>}</div></div><div className="device-actions">{device.status!=='revoked'&&<>{device.status==='pending'&&<button className="device-action-button" onClick={()=>approveDevice(device.id)} disabled={!!deviceAction}><Check size={13}/> Approve</button>}{device.status==='active'&&!device.is_home_gateway&&<button className="device-action-button" onClick={()=>selectGateway(device.id)} disabled={!!deviceAction}><Crown size={13}/> Select gateway</button>}<button className="device-action-button danger" onClick={()=>revokeDevice(device.id)} disabled={!!deviceAction}><Trash2 size={13}/> Revoke</button></>}</div></article>)}</div> : <div className="devices-empty"><Smartphone size={24}/><strong>No devices loaded</strong><span>Sign in once with your owner key to load and manage registered devices.</span></div>}
          {message&&<div className="inline-notice"><Info size={16}/>{message}</div>}
          <div className="device-footnote"><Info size={14}/> Selecting a home gateway only records your choice. The Android gateway service and VPN tunnel still need to be installed and tested.</div>
        </section>
        <div className="notice"><Info size={17}/><p><strong>Development notice:</strong> Invitations are stored and verified by the secure backend. Device registration and management are available, but no VPN tunnel or internet sharing is active yet.</p></div>
      </div> : <div className="page-wrap remote-wrap">
        <section className="welcome-row"><div><div className="eyebrow">JOIN YOUR FAMILY NETWORK</div><h1>Connect from anywhere.</h1><p>Use an invitation from your home network owner.</p></div><div className="mode-chip"><Smartphone size={15}/> Remote mode selected</div></section>
        <section className="remote-card"><div className="remote-visual"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="remote-visual-icon"><Globe2 size={36}/></div><div className="visual-caption"><span className="pulse-dot"/> PRIVATE FAMILY NETWORK</div></div><div className="remote-form-area"><div className="eyebrow">MEMBER ACCESS</div><h2>Join your network</h2><p>Open the invitation on your Android phone. You will enter the separate password inside the ONEWIFI app.</p><form className="join-form" onSubmit={join}><label htmlFor="invite-code">Invitation code or link</label><div className="input-wrap"><Link2 size={17}/><input id="invite-code" value={joinCode} onChange={e=>setJoinCode(e.target.value)} placeholder="Paste your invitation code or link" required/></div><button className="primary-button full-button" type="submit">Continue in ONEWIFI　↗</button><small className="field-hint">The invitation password is entered inside the Android app, never in this browser page.</small></form><button type="button" className="secondary-button full-button" onClick={openAndroidApp}>Open ONEWIFI Android app</button>{message&&<div className="inline-notice"><Info size={16}/>{message}</div>}<div className="join-security"><ShieldCheck size={16}/> Your invitation password stays separate from the link and QR code.</div></div></section>
        <div className="notice"><Info size={17}/><p><strong>Connection not active:</strong> This is an onboarding preview. The remote phone needs an initial internet connection. Real access requires the Android VPN service and home gateway to be installed and running.</p></div>
      </div>}
      <footer className="footer"><span>© 2026 ONEWIFI Private</span><span><ShieldCheck size={14}/> Built for trusted family access</span></footer>
    </main>
  </div>;
}