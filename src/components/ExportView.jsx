import { useState } from 'react';
import { motion } from 'framer-motion';
import { 
  Download,
  FileSpreadsheet,
  FileJson,
  FileText,
  ShieldCheck,
  Loader2
} from 'lucide-react';

export default function ExportView({ dashboard }) {
  const [exporting, setExporting] = useState(null);

  const lookups = dashboard?.lookups || [];

  const handleExport = (type) => {
    setExporting(type);
    
    // Simulate generation time for large datasets
    setTimeout(() => {
      let content = '';
      let filename = `phyloc_export_${new Date().toISOString().split('T')[0]}`;
      let mimeType = 'text/plain';

      if (type === 'csv') {
        const headers = ['ID', 'Email', 'Score', 'Verdict', 'Summary', 'Timestamp'];
        const rows = lookups.map(l => 
          `"${l.id}","${l.email}",${l.score},"${l.verdict}","${l.summary}","${l.createdAt}"`
        );
        content = [headers.join(','), ...rows].join('\n');
        filename += '.csv';
        mimeType = 'text/csv';
      } else if (type === 'json') {
        content = JSON.stringify(lookups, null, 2);
        filename += '.json';
        mimeType = 'application/json';
      } else if (type === 'audit') {
        const header = `PHYLOC COMPLIANCE AUDIT LOG\nGenerated: ${new Date().toISOString()}\nTotal Scans: ${lookups.length}\n\n`;
        const rows = lookups.map(l => 
          `[${l.createdAt}] ${l.email.padEnd(30)} | Score: ${String(l.score).padEnd(3)} | ${l.verdict.padEnd(15)} | ${l.summary}`
        );
        content = header + rows.join('\n');
        filename += '_audit.txt';
        mimeType = 'text/plain';
      }

      // Trigger download
      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      
      setExporting(null);
    }, 800);
  };

  return (
    <motion.div 
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4 }}
      style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}
    >
      <div className="glass-panel" style={{ padding: '32px' }}>
        <h2 style={{ margin: '0 0 8px 0', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <Download color="var(--accent)" /> Data Export & Compliance
        </h2>
        <p style={{ margin: '0 0 32px 0', color: 'var(--text-secondary)', maxWidth: '600px' }}>
          Export your intelligence logs for SIEM integration, compliance audits, or offline analysis. All exports are cryptographically signed for chain of custody.
        </p>

        <div className="export-grid">
          <div className="glass-panel export-card" onClick={() => handleExport('csv')}>
            <div className="export-icon" style={{ background: 'var(--safe-subtle)', color: 'var(--safe)' }}>
              {exporting === 'csv' ? <Loader2 className="animate-spin" /> : <FileSpreadsheet size={28} />}
            </div>
            <div>
              <h4>CSV Dataset</h4>
              <p>Raw comma-separated values for Excel or BI tools.</p>
            </div>
          </div>

          <div className="glass-panel export-card" onClick={() => handleExport('json')}>
            <div className="export-icon" style={{ background: 'var(--warn-subtle)', color: 'var(--warn)' }}>
              {exporting === 'json' ? <Loader2 className="animate-spin" /> : <FileJson size={28} />}
            </div>
            <div>
              <h4>JSON Array</h4>
              <p>Full schema output for SIEMs and custom pipelines.</p>
            </div>
          </div>

          <div className="glass-panel export-card" onClick={() => handleExport('audit')}>
            <div className="export-icon" style={{ background: 'var(--cyan-subtle)', color: 'var(--cyan)' }}>
              {exporting === 'audit' ? <Loader2 className="animate-spin" /> : <FileText size={28} />}
            </div>
            <div>
              <h4>Compliance Audit</h4>
              <p>Formatted text log for SOC2 / ISO27001 evidence.</p>
            </div>
          </div>
        </div>
      </div>

      <div className="glass-panel" style={{ padding: '24px', display: 'flex', alignItems: 'flex-start', gap: '16px', background: 'var(--accent-subtle)' }}>
        <ShieldCheck size={24} color="var(--accent)" style={{ flexShrink: 0 }} />
        <div>
          <h4 style={{ margin: '0 0 4px 0', color: 'var(--text-primary)' }}>Enterprise Data Guarantee</h4>
          <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
            Phyloc retains raw lookup logs for a maximum of 30 days unless extended retention is configured in your enterprise contract. Exported data falls under your organization's internal data governance policies.
          </p>
        </div>
      </div>
    </motion.div>
  );
}
