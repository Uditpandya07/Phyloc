import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { Scale, Zap, CheckCircle2 } from 'lucide-react';

export default function LegalPricingView({ fetchJson, activeView }) {
  const [legalDocs, setLegalDocs] = useState([]);

  useEffect(() => {
    if (activeView === 'legal' && legalDocs.length === 0) {
      fetchJson('/api/legal')
        .then(res => setLegalDocs(res.documents || []))
        .catch(() => {});
    }
  }, [activeView, fetchJson, legalDocs.length]);

  if (activeView === 'pricing') {
    return (
      <motion.div 
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.5 }}
        className="hero-section"
        style={{ padding: '60px 20px', alignItems: 'center' }}
      >
        <Zap size={48} color="var(--warn)" style={{ marginBottom: '24px' }} />
        <h2 className="text-hero" style={{ margin: '0 0 16px 0', letterSpacing: '-0.04em' }}>Enterprise Intelligence</h2>
        <p style={{ color: 'var(--text-secondary)', maxWidth: '600px', margin: '0 0 48px 0', fontSize: '1.2rem' }}>
          Predictable, volume-based pricing for high-throughput security teams.
        </p>

        <div className="dashboard-grid" style={{ maxWidth: '1000px', width: '100%' }}>
          {/* Pro Plan */}
          <div className="glass-panel" style={{ padding: '40px', display: 'flex', flexDirection: 'column' }}>
            <h3 className="text-subtitle" style={{ margin: '0 0 8px 0' }}>Pro</h3>
            <div className="text-price" style={{ fontWeight: 700, margin: '0 0 24px 0' }}>$499<span style={{ fontSize: '1rem', color: 'var(--text-secondary)' }}>/mo</span></div>
            <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 32px 0', display: 'flex', flexDirection: 'column', gap: '16px', flex: 1 }}>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--safe)" /> 50,000 API Lookups / mo</li>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--safe)" /> Standard Integrations</li>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--safe)" /> Email Support</li>
            </ul>
            <button className="btn-primary" style={{ width: '100%' }}>Upgrade to Pro</button>
          </div>

          {/* Enterprise Plan */}
          <div className="glass-panel" style={{ padding: '40px', display: 'flex', flexDirection: 'column', border: '1px solid var(--accent)' }}>
            <div style={{ background: 'var(--accent)', color: '#000', fontSize: '0.8rem', fontWeight: 700, padding: '4px 12px', borderRadius: '999px', alignSelf: 'flex-start', marginBottom: '16px' }}>MOST POPULAR</div>
            <h3 className="text-subtitle" style={{ margin: '0 0 8px 0' }}>Enterprise</h3>
            <div className="text-price" style={{ fontWeight: 700, margin: '0 0 24px 0' }}>Custom</div>
            <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 32px 0', display: 'flex', flexDirection: 'column', gap: '16px', flex: 1 }}>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--accent)" /> Unlimited API Lookups</li>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--accent)" /> SSO & Advanced Audit Trails</li>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--accent)" /> Dedicated Success Manager</li>
              <li style={{ display: 'flex', gap: '8px' }}><CheckCircle2 size={18} color="var(--accent)" /> Custom SLA</li>
            </ul>
            <button className="btn-primary" style={{ width: '100%', background: 'var(--accent)', color: '#fff' }}>Contact Sales</button>
          </div>
        </div>
      </motion.div>
    );
  }

  return (
    <motion.div 
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5 }}
      style={{ maxWidth: '800px', margin: '0 auto', padding: '40px 0' }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: '16px', marginBottom: '40px' }}>
        <Scale size={40} color="var(--text-secondary)" />
        <div>
          <h2 className="text-title" style={{ margin: '0 0 8px 0', letterSpacing: '-0.02em' }}>Legal & Compliance</h2>
          <p style={{ color: 'var(--text-secondary)', margin: 0, fontSize: '1.1rem' }}>
            Operational boundaries and transparent data policies.
          </p>
        </div>
      </div>

      {legalDocs.map((doc, idx) => (
        <div key={idx} className="glass-panel" style={{ padding: '40px', marginBottom: '24px' }}>
          <h3 className="text-subtitle" style={{ margin: '0 0 8px 0' }}>{doc.title}</h3>
          <p style={{ color: 'var(--text-secondary)', fontWeight: 600, margin: '0 0 24px 0' }}>{doc.subtitle}</p>
          <ul style={{ paddingLeft: '20px', margin: 0, color: 'var(--text-primary)', lineHeight: 1.6 }}>
            {doc.points.map((pt, i) => (
              <li key={i} style={{ marginBottom: '12px' }}>{pt}</li>
            ))}
          </ul>
        </div>
      ))}
    </motion.div>
  );
}
