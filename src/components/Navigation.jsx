import { useState, useEffect } from 'react';
import { LogOut, Menu, X } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import PhylocLogo from './PhylocLogo';

export default function Navigation({ profileName, activeView, setActiveView, onSignOut }) {
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const navItems = [
    { id: "dashboard", label: "Dashboard" },
    { id: "results", label: "Results" },
    { id: "threat-feed", label: "Threat Feed" },
    { id: "bulk", label: "Bulk Scan" },
    { id: "export", label: "Export" },
    { id: "api", label: "API" },
    { id: "settings", label: "Settings" },
  ];

  // Close sidebar when navigating or resizing
  useEffect(() => {
    setIsMobileMenuOpen(false);
  }, [activeView]);

  useEffect(() => {
    const handleResize = () => {
      if (window.innerWidth > 768) setIsMobileMenuOpen(false);
    };
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  return (
    <>
      <motion.header 
        className="nav-header"
        initial={{ y: -80 }}
        animate={{ y: 0 }}
        transition={{ type: "spring", stiffness: 300, damping: 30 }}
      >
        <div className="nav-brand" onClick={() => setActiveView('dashboard')}>
          <PhylocLogo size={28} showText={true} />
        </div>
        
        {/* Desktop Links */}
        <div className="nav-links desktop-only">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={activeView === item.id ? "active" : ""}
              onClick={() => setActiveView(item.id)}
            >
              {item.label}
            </button>
          ))}
        </div>
        
        <div className="nav-actions">
          {profileName && (
            <div className="profile-avatar">
              {profileName.charAt(0).toUpperCase()}
            </div>
          )}
          <button className="btn-signout" onClick={onSignOut} title="Sign Out">
            <LogOut size={16} />
          </button>
          <button className="mobile-menu-btn" onClick={() => setIsMobileMenuOpen(true)}>
            <Menu size={24} />
          </button>
        </div>
      </motion.header>

      {/* Mobile Sidebar */}
      <AnimatePresence>
        {isMobileMenuOpen && (
          <div className="sidebar-overlay">
            <motion.div 
              className="sidebar-backdrop"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setIsMobileMenuOpen(false)}
            />
            <motion.div 
              className="sidebar-content glass-panel"
              initial={{ x: '100%' }}
              animate={{ x: 0 }}
              exit={{ x: '100%' }}
              transition={{ type: "spring", damping: 25, stiffness: 200 }}
            >
              <div className="sidebar-header">
                <h3>Menu</h3>
                <button className="btn-close" onClick={() => setIsMobileMenuOpen(false)}>
                  <X size={24} />
                </button>
              </div>
              <div className="sidebar-links">
                {navItems.map((item) => (
                  <button
                    key={item.id}
                    className={activeView === item.id ? "active" : ""}
                    onClick={() => setActiveView(item.id)}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
