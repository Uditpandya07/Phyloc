import { useState } from 'react';
import { motion } from 'framer-motion';
import { User, Lock, MonitorSmartphone, XCircle } from 'lucide-react';

export default function SettingsView({ dashboard, token, fetchJson }) {
  const [profileName, setProfileName] = useState(dashboard?.team?.[0]?.name || "");
  const [passwords, setPasswords] = useState({ current: "", new: "" });
  const [toast, setToast] = useState("");

  const handleUpdateProfile = async (e) => {
    e.preventDefault();
    try {
      await fetchJson(`/api/auth/profile`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name: profileName })
      });
      setToast("Profile updated successfully.");
    } catch (error) {
      setToast(error.message);
    }
  };

  const handleUpdatePassword = async (e) => {
    e.preventDefault();
    try {
      await fetchJson(`/api/auth/password`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ currentPassword: passwords.current, nextPassword: passwords.new })
      });
      setPasswords({ current: "", new: "" });
      setToast("Password updated successfully.");
    } catch (error) {
      setToast(error.message);
    }
  };

  const handleRevokeSession = async (sessionId) => {
    try {
      await fetchJson(`/api/sessions/${sessionId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      setToast("Session revoked.");
    } catch (error) {
      setToast(error.message);
    }
  };

  return (
    <motion.div 
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
    >
      <div className="dashboard-grid">
        <div className="glass-panel" style={{ padding: '32px' }}>
          <h3 style={{ margin: '0 0 24px 0', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <User size={20} /> Edit Profile
          </h3>
          <form onSubmit={handleUpdateProfile} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="form-group">
              <label>Display Name</label>
              <input 
                type="text" 
                className="form-input" 
                value={profileName} 
                onChange={(e) => setProfileName(e.target.value)} 
                required 
              />
            </div>
            <button type="submit" className="btn-primary" style={{ alignSelf: 'flex-start' }}>Save Changes</button>
          </form>
          {toast && toast.includes("Profile") && <div style={{ color: 'var(--safe)', marginTop: '16px' }}>{toast}</div>}
        </div>

        <div className="glass-panel" style={{ padding: '32px' }}>
          <h3 style={{ margin: '0 0 24px 0', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Lock size={20} /> Security
          </h3>
          <form onSubmit={handleUpdatePassword} style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="form-group">
              <label>Current Password</label>
              <input 
                type="password" 
                className="form-input" 
                value={passwords.current} 
                onChange={(e) => setPasswords({...passwords, current: e.target.value})} 
                required 
              />
            </div>
            <div className="form-group">
              <label>New Password (min 10 chars)</label>
              <input 
                type="password" 
                className="form-input" 
                value={passwords.new} 
                onChange={(e) => setPasswords({...passwords, new: e.target.value})} 
                required 
              />
            </div>
            <button type="submit" className="btn-primary" style={{ alignSelf: 'flex-start' }}>Update Password</button>
          </form>
          {toast && toast.includes("Password") && <div style={{ color: 'var(--safe)', marginTop: '16px' }}>{toast}</div>}
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="glass-panel" style={{ padding: '32px', gridColumn: 'span 2' }}>
          <h3 style={{ margin: '0 0 24px 0', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <MonitorSmartphone size={20} /> Active Sessions
          </h3>
          <p style={{ color: 'var(--text-secondary)', marginBottom: '24px' }}>
            Manage devices currently signed in to your account.
          </p>
          <div className="history-table-container">
            <table className="history-table">
              <thead>
                <tr>
                  <th>Device / Browser</th>
                  <th>IP Address</th>
                  <th>Last Active</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.sessions || []).map((session) => (
                  <tr key={session.id}>
                    <td>
                      <div style={{ fontWeight: 500, maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {session.userAgent}
                      </div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        Created: {new Date(session.createdAt).toLocaleDateString()}
                      </div>
                    </td>
                    <td style={{ fontFamily: 'monospace' }}>{session.ipAddress}</td>
                    <td>{new Date(session.lastSeenAt).toLocaleString()}</td>
                    <td>
                      <button 
                        onClick={() => handleRevokeSession(session.id)}
                        style={{ background: 'none', border: 'none', color: 'var(--danger)', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '4px' }}
                      >
                        <XCircle size={16} /> Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {toast && toast.includes("Session") && <div style={{ color: 'var(--safe)', marginTop: '16px' }}>{toast}</div>}
        </div>
      </div>
    </motion.div>
  );
}
