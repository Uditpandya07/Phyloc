import { useState } from 'react';
import { motion } from 'framer-motion';
import { Key, RefreshCcw, Loader2, Code2, Terminal } from 'lucide-react';

export default function ApiView({ dashboard, token, fetchJson }) {
  const [loading, setLoading] = useState(false);
  const [toast, setToast] = useState("");
  const [revealedKey, setRevealedKey] = useState("");

  const handleRotateKey = async () => {
    setLoading(true);
    setRevealedKey("");
    try {
      const result = await fetchJson(`/api/api-keys/rotate`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      setRevealedKey(result.plaintextKey);
      setToast("API Key rotated successfully. Copy it now, it won't be shown again.");
    } catch (error) {
      setToast(error.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <motion.div 
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
    >
      <div className="dashboard-grid">
        <div className="glass-panel" style={{ padding: '32px', gridColumn: 'span 2' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px' }}>
            <div>
              <h3 style={{ margin: '0 0 8px 0', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Key size={20} /> Developer API
              </h3>
              <p style={{ color: 'var(--text-secondary)', margin: 0 }}>
                Manage your API keys and integrate Truemail intelligence directly into your infrastructure.
              </p>
            </div>
            <button 
              onClick={handleRotateKey} 
              className="btn-primary"
              disabled={loading}
              style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '10px 20px', background: 'var(--bg-tertiary)' }}
            >
              {loading ? <Loader2 size={16} className="animate-spin" /> : <RefreshCcw size={16} />}
              Rotate Key
            </button>
          </div>

          {revealedKey && (
            <div style={{ padding: '16px', background: 'rgba(50,215,75,0.1)', border: '1px solid var(--safe)', borderRadius: 'var(--radius-md)', marginBottom: '24px' }}>
              <p style={{ margin: '0 0 8px 0', fontWeight: '600', color: 'var(--safe)' }}>Your New API Key</p>
              <code style={{ fontSize: '1.2rem', fontFamily: 'monospace', color: 'var(--text-primary)' }}>{revealedKey}</code>
              <p style={{ margin: '8px 0 0 0', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>Please copy this key immediately. You will not be able to see it again.</p>
            </div>
          )}
          {toast && !revealedKey && <div style={{ color: 'var(--safe)', marginBottom: '24px' }}>{toast}</div>}

          <div className="history-table-container">
            <table className="history-table">
              <thead>
                <tr>
                  <th>Key Name</th>
                  <th>Preview</th>
                  <th>Created</th>
                  <th>Last Used</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.apiKeys || []).length === 0 ? (
                  <tr>
                    <td colSpan="4" style={{ textAlign: 'center', color: 'var(--text-tertiary)', padding: '24px' }}>
                      No API keys generated.
                    </td>
                  </tr>
                ) : (
                  dashboard.apiKeys.map((k) => (
                    <tr key={k.id}>
                      <td>{k.name}</td>
                      <td style={{ fontFamily: 'monospace' }}>{k.preview}</td>
                      <td>{new Date(k.createdAt).toLocaleDateString()}</td>
                      <td>{k.lastUsedAt ? new Date(k.lastUsedAt).toLocaleString() : 'Never'}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="glass-panel" style={{ padding: '32px' }}>
          <h4 style={{ display: 'flex', alignItems: 'center', gap: '8px', margin: '0 0 16px 0' }}>
            <Terminal size={18} /> cURL Example
          </h4>
          <pre style={{ background: 'var(--bg-primary)', padding: '16px', borderRadius: 'var(--radius-sm)', overflowX: 'auto', fontSize: '0.85rem', border: '1px solid var(--border)' }}>
            <code>
{`curl -X POST https://api.truemail.io/v1/lookups \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: YOUR_API_KEY" \\
  -d '{"email":"test@example.com"}'`}
            </code>
          </pre>
        </div>
        
        <div className="glass-panel" style={{ padding: '32px' }}>
          <h4 style={{ display: 'flex', alignItems: 'center', gap: '8px', margin: '0 0 16px 0' }}>
            <Code2 size={18} /> Node.js Example
          </h4>
          <pre style={{ background: 'var(--bg-primary)', padding: '16px', borderRadius: 'var(--radius-sm)', overflowX: 'auto', fontSize: '0.85rem', border: '1px solid var(--border)' }}>
            <code>
{`const response = await fetch('https://api.truemail.io/v1/lookups', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-API-Key': 'YOUR_API_KEY'
  },
  body: JSON.stringify({ email: 'test@example.com' })
});

const data = await response.json();
console.log(data.trustScore);`}
            </code>
          </pre>
        </div>
      </div>
    </motion.div>
  );
}
