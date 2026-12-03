import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './style.css';

class AppErrorBoundary extends React.Component {
  constructor(props) { super(props); this.state = { error: null }; }
  static getDerivedStateFromError(error) { return { error }; }
  componentDidCatch(error) { console.error('ONEWIFI render error:', error); }
  render() {
    if (this.state.error) return <div style={{fontFamily:'Arial,sans-serif',padding:'40px',maxWidth:700,margin:'10vh auto',color:'#123'}}><h1>ONEWIFI could not load</h1><p>The dashboard encountered a browser error.</p><pre style={{whiteSpace:'pre-wrap',background:'#f2f5f7',padding:16,borderRadius:8}}>{String(this.state.error)}</pre><button onClick={()=>window.location.reload()}>Reload dashboard</button></div>;
    return this.props.children;
  }
}

window.addEventListener('error', event => console.error('ONEWIFI browser error:', event.error || event.message));
window.addEventListener('unhandledrejection', event => console.error('ONEWIFI async error:', event.reason));
createRoot(document.getElementById('root')).render(<AppErrorBoundary><App /></AppErrorBoundary>);
