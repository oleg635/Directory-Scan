/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';
import { Shield, RefreshCw, Search, AlertTriangle, CheckCircle, Clock, Globe, Database, Eye, Settings, X, Folder, File, ChevronRight, ChevronUp } from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';

interface Site {
  _row: number;
  WebSites: string;
  file_protocol: string;
  ftp_host: string;
  ftp_port: string;
  ftp_username: string;
  ftp_password: string;
  root_directory: string;
  Status: string;
  'Last check': string;
  'file list': string;
  'confirmed file list': string;
  'Added files': string;
  files_to_check: string;
  malware_analysis: string;
}

interface FileToCheck {
  path: string;
  checksum: string;
  status: string;
}

export default function App() {
  const [sites, setSites] = useState<Site[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState<number | null>(null);
  const [testing, setTesting] = useState<number | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [currentSite, setCurrentSite] = useState<Site | null>(null);
  const [currentPath, setCurrentPath] = useState('/');
  const [dirContent, setDirContent] = useState<{ directories: string[], files: string[] }>({ directories: [], files: [] });
  const [selectedFiles, setSelectedFiles] = useState<string[]>([]);
  const [browsing, setBrowsing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [isBulkScanning, setIsBulkScanning] = useState(false);

  useEffect(() => {
    fetchSites();
  }, []);

  const testConnection = async (site: Site) => {
    setTesting(site._row);
    try {
      const res = await fetch('/api/test-connection', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(site),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      alert(data.message);
    } catch (err: any) {
      alert('Connection failed: ' + err.message);
    } finally {
      setTesting(null);
    }
  };

  const fetchSites = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/sites');
      const data = await res.json();
      setSites(data);
    } catch (err) {
      console.error('Failed to fetch sites:', err);
    } finally {
      setLoading(false);
    }
  };

  const runScan = async (site: Site) => {
    setScanning(site._row);
    try {
      const res = await fetch(`/api/scan/${site._row}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(site),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      
      // Update local state for this specific site only
      setSites(prev => prev.map(s => s._row === site._row ? { 
        ...s, 
        Status: data.status,
        'Last check': new Date().toISOString().replace('T', ' ').split('.')[0],
        'file list': JSON.stringify(data.files),
        'confirmed file list': JSON.stringify(data.confirmed_files),
        'Added files': JSON.stringify({ added: data.added, removed: data.removed }),
        files_to_check: JSON.stringify(data.files_to_check),
        malware_analysis: JSON.stringify(data.malware_analysis)
      } : s));
    } catch (err: any) {
      console.error(`Scan failed for site ${site.WebSites}:`, err.message);
      // We don't alert here to not break bulk scanning, but we could add a toast
    } finally {
      setScanning(null);
    }
  };

  const scanAllSites = async () => {
    if (isBulkScanning) return;
    setIsBulkScanning(true);
    try {
      for (const site of sites) {
        await runScan(site);
      }
    } catch (err) {
      console.error('Bulk scan error:', err);
    } finally {
      setIsBulkScanning(false);
    }
  };

  const openBrowser = async (site: Site) => {
    setCurrentSite(site);
    setModalOpen(true);
    setCurrentPath('/');
    
    // Pre-select files from "files_to_check"
    let toCheck: string[] = [];
    try {
      const parsed = JSON.parse(site.files_to_check || '[]');
      toCheck = parsed.map((f: any) => typeof f === 'string' ? f : f.path);
    } catch (e) {
      toCheck = [];
    }
    setSelectedFiles(toCheck);
    
    await loadDirectory(site, '/');
  };

  const loadDirectory = async (site: Site, path: string) => {
    setBrowsing(true);
    try {
      const res = await fetch('/api/list-directory', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ site, path }),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      setDirContent(data);
      setCurrentPath(path);
    } catch (err: any) {
      alert('Failed to load directory: ' + err.message);
    } finally {
      setBrowsing(false);
    }
  };

  const toggleFileSelection = (path: string) => {
    setSelectedFiles(prev => 
      prev.includes(path) ? prev.filter(p => p !== path) : [...prev, path]
    );
  };

  const saveSelectedFiles = async () => {
    if (!currentSite) return;
    setSaving(true);

    try {
      // If no files selected, we just save an empty list
      let updated = [];
      if (selectedFiles.length > 0) {
        const res = await fetch('/api/get-checksums', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ site: currentSite, files: selectedFiles.map(p => ({ path: p })) }),
        });
        updated = await res.json();
      }

      // Update the site object locally and on server
      const updatedSite = { ...currentSite, files_to_check: JSON.stringify(updated) };
      await runScan(updatedSite); // This will also save it to the sheet
      setModalOpen(false);
    } catch (err: any) {
      alert('Failed to save files: ' + err.message);
    } finally {
      setSaving(false);
    }
  };

  const viewFile = async (site: Site, path: string) => {
    try {
      const res = await fetch('/api/view-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ site, path }),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      
      const win = window.open('', '_blank');
      if (win) {
        win.document.write(`<pre style="white-space:pre-wrap; font-family: monospace; padding: 20px;">${data.content.replace(/[&<>]/g, (c: string) => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c as keyof typeof c] || c))}</pre>`);
      }
    } catch (err: any) {
      alert('Failed to view file: ' + err.message);
    }
  };

  const fixFile = async (site: Site, path: string) => {
    let files: FileToCheck[] = [];
    try {
      files = JSON.parse(site.files_to_check || '[]');
    } catch (e) { files = []; }

    const idx = files.findIndex(f => f.path === path);
    if (idx !== -1) {
      files[idx].status = 'ok';
      files[idx].checksum = ''; // Clear checksum to approve the current state as new baseline
      const updatedSite = { ...site, files_to_check: JSON.stringify(files) };
      await runScan(updatedSite);
    }
  };

  const confirmFile = async (site: Site, path: string, type: 'added' | 'removed' = 'added') => {
    try {
      const res = await fetch('/api/confirm-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ row: site._row, path, type }),
      });
      const data = await res.json();
      if (data.error) throw new Error(data.error);
      
      // Update local state
      setSites(prev => prev.map(s => s._row === site._row ? {
        ...s,
        'confirmed file list': JSON.stringify(data.confirmed)
      } : s));
      
      // Run a scan to refresh the "Added files" list
      const updatedSite = sites.find(s => s._row === site._row);
      if (updatedSite) {
        await runScan({ ...updatedSite, 'confirmed file list': JSON.stringify(data.confirmed) });
      }
    } catch (err: any) {
      alert('Failed to confirm file: ' + err.message);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#1E293B] font-sans">
      {/* Header */}
      <header className="bg-white border-b border-[#E2E8F0] px-8 py-6 sticky top-0 z-10 shadow-sm">
        <div className="max-w-[1400px] mx-auto flex justify-between items-center">
          <div className="flex items-center gap-4">
            <div className="bg-[#2563EB] p-2.5 rounded-xl shadow-lg shadow-blue-200">
              <Shield className="text-white w-7 h-7" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-tight text-[#0F172A]">Directory Scan</h1>
              <p className="text-sm text-[#64748B] font-medium">Remote File Integrity Monitor</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <button 
              onClick={scanAllSites}
              disabled={loading || isBulkScanning || sites.length === 0}
              className="flex items-center gap-2 bg-[#2563EB] text-white px-5 py-2.5 rounded-xl text-sm font-semibold hover:bg-[#1D4ED8] transition-all active:scale-95 disabled:opacity-50 shadow-md shadow-blue-200"
            >
              <Shield className={`w-4.5 h-4.5 ${isBulkScanning ? 'animate-pulse' : ''}`} />
              {isBulkScanning ? 'Scanning All...' : 'Start Scanning'}
            </button>
            <button 
              onClick={fetchSites}
              disabled={loading || isBulkScanning}
              className="flex items-center gap-2 bg-white border border-[#E2E8F0] px-5 py-2.5 rounded-xl text-sm font-semibold hover:bg-[#F1F5F9] transition-all active:scale-95 disabled:opacity-50 shadow-sm"
            >
              <RefreshCw className={`w-4.5 h-4.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh Sites
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-[1400px] mx-auto px-8 py-10">
        <div className="bg-white rounded-[2rem] border border-[#E2E8F0] overflow-hidden shadow-xl shadow-slate-200/50">
          <div className="px-8 py-6 border-b border-[#E2E8F0] flex justify-between items-center bg-[#F8FAFC]/50">
            <h2 className="font-bold text-lg text-[#0F172A]">Website Inventory</h2>
            <div className="relative">
              <Search className="w-4.5 h-4.5 absolute left-4 top-1/2 -translate-y-1/2 text-[#94A3B8]" />
              <input 
                type="text" 
                placeholder="Search websites..." 
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-11 pr-5 py-2.5 bg-white border border-[#E2E8F0] rounded-xl text-sm focus:outline-none focus:ring-4 focus:ring-[#2563EB]/10 focus:border-[#2563EB] w-80 transition-all"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] text-[#64748B] text-xs uppercase tracking-[0.1em] font-bold border-b border-[#E2E8F0]">
                  <th className="px-8 py-5 w-[25%]">Website</th>
                  <th className="px-8 py-5 w-[10%]">Files</th>
                  <th className="px-8 py-5 w-[12%]">Status</th>
                  <th className="px-8 py-5 w-[18%]">Added Files</th>
                  <th className="px-8 py-5 w-[25%]">Files To Check</th>
                  <th className="px-8 py-5 w-[10%] text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                <AnimatePresence>
                  {loading ? (
                    <tr>
                      <td colSpan={6} className="px-8 py-24 text-center text-[#94A3B8]">
                        <RefreshCw className="w-10 h-10 animate-spin mx-auto mb-4 text-[#2563EB]" />
                        <p className="font-medium">Loading inventory from Google Sheets...</p>
                      </td>
                    </tr>
                  ) : sites.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-8 py-24 text-center text-[#94A3B8]">
                        <Database className="w-12 h-12 mx-auto mb-4 opacity-20" />
                        <p className="font-medium text-lg">No websites found in your sheet.</p>
                        <p className="text-sm">Make sure your Google Sheet is correctly configured.</p>
                      </td>
                    </tr>
                  ) : sites.filter(s => s.WebSites.toLowerCase().includes(searchQuery.toLowerCase())).length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-8 py-24 text-center text-[#94A3B8]">
                        <Search className="w-12 h-12 mx-auto mb-4 opacity-20" />
                        <p className="font-medium text-lg">No results found for "{searchQuery}"</p>
                        <p className="text-sm">Try searching for a different website name.</p>
                      </td>
                    </tr>
                  ) : (
                    sites
                      .filter(s => s.WebSites.toLowerCase().includes(searchQuery.toLowerCase()))
                      .map((site) => {
                      let filesToCheck: FileToCheck[] = [];
                      try {
                        filesToCheck = JSON.parse(site.files_to_check || '[]');
                      } catch (e) { filesToCheck = []; }

                      let fileList: string[] = [];
                      try {
                        fileList = JSON.parse(site['file list'] || '[]');
                      } catch (e) { fileList = []; }

                      let malwareAnalysis = [];
                      try {
                        malwareAnalysis = site.malware_analysis ? JSON.parse(site.malware_analysis) : [];
                      } catch (e) { malwareAnalysis = []; }

                      return (
                        <motion.tr 
                          key={site._row}
                          initial={{ opacity: 0, y: 10 }}
                          animate={{ opacity: 1, y: 0 }}
                          className="group hover:bg-[#F8FAFC] transition-colors"
                        >
                          <td className="px-8 py-6">
                            <div className="font-bold text-[#0F172A] group-hover:text-[#2563EB] transition-colors">{site.WebSites}</div>
                            <div className="text-xs text-[#94A3B8] font-mono mt-1">{site.ftp_host}</div>
                          </td>
                          <td className="px-8 py-6">
                            <span className="font-mono text-sm font-semibold text-[#64748B]">
                              {fileList.length || '–'}
                            </span>
                          </td>
                          <td className="px-8 py-6">
                            <div className="flex flex-col gap-1.5">
                              <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold w-fit ${
                                site.Status?.includes('mismatch') || site.Status?.includes('changed') || site.Status?.includes('malware')
                                  ? 'bg-red-50 text-red-600 border border-red-100'
                                  : site.Status === 'no changes'
                                  ? 'bg-emerald-50 text-emerald-600 border border-emerald-100'
                                  : 'bg-slate-100 text-slate-500'
                              }`}>
                                {site.Status === 'no changes' ? <CheckCircle className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                                {site.Status || 'Not scanned'}
                              </span>
                              {site['Last check'] && (
                                <span className="text-[10px] text-[#94A3B8] font-medium flex items-center gap-1">
                                  <Clock className="w-3 h-3" />
                                  {site['Last check']}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-8 py-6">
                            <div className="space-y-2">
                              {(() => {
                                let changes: { added: string[], removed: string[] } = { added: [], removed: [] };
                                try {
                                  const raw = site['Added files'] || '[]';
                                  if (raw.startsWith('{')) {
                                    changes = JSON.parse(raw);
                                  } else {
                                    changes = { added: JSON.parse(raw), removed: [] };
                                  }
                                } catch (e) { 
                                  changes = { added: [], removed: [] }; 
                                }
                                
                                if (changes.added.length === 0 && changes.removed.length === 0) return <span className="text-xs text-[#94A3B8] italic">None</span>;
                                
                                return (
                                  <ul className="space-y-1">
                                    {changes.added.map((f, i) => (
                                      <li key={`add-${i}`} className="flex items-center gap-1 group/added">
                                        <button 
                                          onClick={() => viewFile(site, f)}
                                          className="text-[10px] font-mono bg-amber-50 text-amber-700 px-2 py-1 rounded border border-amber-100 truncate max-w-[120px] hover:bg-amber-100 transition-colors text-left flex-1" 
                                          title={`Click to view: ${f}`}
                                        >
                                          {f.split('/').pop()}
                                        </button>
                                        <button 
                                          onClick={() => confirmFile(site, f, 'added')}
                                          className="p-1 bg-emerald-50 text-emerald-600 rounded border border-emerald-100 opacity-0 group-hover/added:opacity-100 transition-opacity hover:bg-emerald-100"
                                          title="Confirm as safe"
                                        >
                                          <CheckCircle className="w-3 h-3" />
                                        </button>
                                      </li>
                                    ))}
                                    {changes.removed.map((f, i) => (
                                      <li key={`rem-${i}`} className="flex items-center gap-1 group/removed">
                                        <div 
                                          className="text-[10px] font-mono bg-blue-50 text-blue-700 px-2 py-1 rounded border border-blue-100 truncate max-w-[120px] flex-1" 
                                          title={`Removed: ${f}`}
                                        >
                                          {f.split('/').pop()}
                                        </div>
                                        <button 
                                          onClick={() => confirmFile(site, f, 'removed')}
                                          className="p-1 bg-emerald-50 text-emerald-600 rounded border border-emerald-100 opacity-0 group-hover/removed:opacity-100 transition-opacity hover:bg-emerald-100"
                                          title="Confirm removal"
                                        >
                                          <CheckCircle className="w-3 h-3" />
                                        </button>
                                      </li>
                                    ))}
                                  </ul>
                                );
                              })()}
                            </div>
                          </td>
                          <td className="px-8 py-6">
                            <div className="space-y-4">
                              {/* Integrity Checks */}
                              {filesToCheck.length > 0 && (
                                <div className="space-y-2">
                                  <p className="text-[10px] font-bold text-[#94A3B8] uppercase tracking-wider">Integrity Checks</p>
                                  <ul className="space-y-1.5">
                                    {filesToCheck.map((f, i) => (
                                      <li key={i} className={`text-xs flex items-center justify-between group/file p-2 rounded-lg border ${
                                        f.status === 'mismatch' 
                                          ? 'bg-red-50 border-red-100 text-red-700' 
                                          : 'bg-slate-50 border-slate-100 text-[#475569]'
                                      }`}>
                                        <span className="font-mono truncate max-w-[180px]" title={f.path}>{f.path}</span>
                                        <div className="flex items-center gap-1.5 opacity-0 group-hover/file:opacity-100 transition-opacity">
                                          <button 
                                            onClick={() => viewFile(site, f.path)}
                                            className="p-1 hover:bg-white rounded shadow-sm transition-colors"
                                            title="View File"
                                          >
                                            <Eye className="w-3 h-3" />
                                          </button>
                                          {f.status === 'mismatch' && (
                                            <button 
                                              onClick={() => fixFile(site, f.path)}
                                              disabled={scanning === site._row}
                                              className="p-1 hover:bg-white rounded shadow-sm transition-colors text-emerald-600 disabled:opacity-50"
                                              title="Approve Change"
                                            >
                                              {scanning === site._row ? (
                                                <RefreshCw className="w-3 h-3 animate-spin" />
                                              ) : (
                                                <Settings className="w-3 h-3" />
                                              )}
                                            </button>
                                          )}
                                        </div>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}

                              {/* Malware Findings */}
                              {malwareAnalysis.length > 0 && (
                                <div className="space-y-2">
                                  <p className="text-[10px] font-bold text-red-400 uppercase tracking-wider">AI Malware Analysis</p>
                                  <ul className="space-y-1.5">
                                    {malwareAnalysis.map((m: any, i: number) => (
                                      <li key={i} className="text-[11px] bg-red-50/50 border border-red-100 p-2.5 rounded-lg text-red-800">
                                        <div className="font-mono font-bold mb-1 flex items-center gap-1.5">
                                          <Shield className="w-3 h-3" />
                                          {m.path}
                                        </div>
                                        <p className="leading-relaxed opacity-90">{m.analysis}</p>
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}

                              {filesToCheck.length === 0 && malwareAnalysis.length === 0 && (
                                <span className="text-xs text-[#94A3B8] italic">No active threats or integrity checks</span>
                              )}
                            </div>
                          </td>
                          <td className="px-8 py-6 text-right">
                            <div className="flex flex-col gap-2 items-end">
                              <button 
                                onClick={() => runScan(site)}
                                disabled={scanning === site._row}
                                className="bg-[#2563EB] text-white px-4 py-2 rounded-xl text-xs font-bold hover:bg-[#1D4ED8] transition-all shadow-md shadow-blue-200 disabled:opacity-50 w-32"
                              >
                                {scanning === site._row ? 'Scanning...' : 'Scan Site'}
                              </button>
                              <div className="flex gap-2 w-32">
                                <button 
                                  onClick={() => testConnection(site)}
                                  disabled={testing === site._row}
                                  className="flex-1 bg-white border border-[#E2E8F0] text-[#475569] px-2 py-2 rounded-xl text-[10px] font-bold hover:bg-[#F8FAFC] transition-all disabled:opacity-50"
                                >
                                  {testing === site._row ? '...' : 'Test'}
                                </button>
                                <button 
                                  onClick={() => openBrowser(site)}
                                  className="flex-1 bg-white border border-[#E2E8F0] text-[#475569] px-2 py-2 rounded-xl text-[10px] font-bold hover:bg-[#F8FAFC] transition-all"
                                >
                                  Browse
                                </button>
                              </div>
                            </div>
                          </td>
                        </motion.tr>
                      );
                    })
                  )}
                </AnimatePresence>
              </tbody>
            </table>
          </div>
        </div>
      </main>

      {/* File Browser Modal */}
      <AnimatePresence>
        {modalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-6">
            <motion.div 
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setModalOpen(false)}
              className="absolute inset-0 bg-[#0F172A]/60 backdrop-blur-sm"
            />
            <motion.div 
              initial={{ opacity: 0, scale: 0.95, y: 20 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 20 }}
              className="relative bg-white w-full max-w-2xl rounded-[2.5rem] shadow-2xl overflow-hidden flex flex-col max-h-[85vh]"
            >
              <div className="px-8 py-8 border-b border-[#F1F5F9] flex justify-between items-center bg-[#F8FAFC]">
                <div>
                  <h3 className="text-xl font-bold text-[#0F172A]">Remote File Browser</h3>
                  <p className="text-sm text-[#64748B] font-medium mt-1">{currentSite?.WebSites}</p>
                </div>
                <button 
                  onClick={() => setModalOpen(false)}
                  className="p-2 hover:bg-[#F1F5F9] rounded-full transition-colors"
                >
                  <X className="w-6 h-6 text-[#94A3B8]" />
                </button>
              </div>

              <div className="p-8 overflow-y-auto flex-1">
                <div className="flex items-center gap-2 mb-6 bg-[#F1F5F9] p-3 rounded-xl">
                  <Folder className="w-4 h-4 text-[#64748B]" />
                  <span className="text-sm font-mono font-bold text-[#475569]">{currentPath}</span>
                </div>

                <div className="space-y-1">
                  {currentPath !== '/' && (
                    <button 
                      onClick={() => loadDirectory(currentSite!, currentPath.split('/').slice(0, -1).join('/') || '/')}
                      className="w-full flex items-center gap-3 p-3 hover:bg-[#F8FAFC] rounded-xl transition-colors text-sm font-bold text-[#2563EB]"
                    >
                      <ChevronUp className="w-4 h-4" />
                      [Parent Directory]
                    </button>
                  )}

                  {browsing ? (
                    <div className="py-12 text-center text-[#94A3B8]">
                      <RefreshCw className="w-8 h-8 animate-spin mx-auto mb-3 text-[#2563EB]" />
                      <p className="font-medium">Listing remote directory...</p>
                    </div>
                  ) : (
                    <>
                      {dirContent.directories.map(dir => (
                        <button 
                          key={dir}
                          onClick={() => loadDirectory(currentSite!, (currentPath === '/' ? '' : currentPath) + '/' + dir)}
                          className="w-full flex items-center gap-3 p-3 hover:bg-[#F8FAFC] rounded-xl transition-colors text-sm font-semibold group"
                        >
                          <Folder className="w-4 h-4 text-[#F59E0B] group-hover:scale-110 transition-transform" />
                          {dir}
                          <ChevronRight className="w-4 h-4 ml-auto text-[#CBD5E1]" />
                        </button>
                      ))}
                      {dirContent.files.map(file => {
                        const fullPath = (currentPath === '/' ? '' : currentPath) + '/' + file;
                        const isSelected = selectedFiles.includes(fullPath);
                        return (
                          <div 
                            key={file}
                            onClick={() => toggleFileSelection(fullPath)}
                            className={`flex items-center gap-3 p-3 rounded-xl transition-all cursor-pointer group ${
                              isSelected ? 'bg-blue-50 border border-blue-100' : 'hover:bg-[#F8FAFC] border border-transparent'
                            }`}
                          >
                            <div className={`w-5 h-5 rounded border flex items-center justify-center transition-all ${
                              isSelected ? 'bg-[#2563EB] border-[#2563EB]' : 'border-[#CBD5E1] bg-white'
                            }`}>
                              {isSelected && <CheckCircle className="w-3.5 h-3.5 text-white" />}
                            </div>
                            <File className="w-4 h-4 text-[#94A3B8]" />
                            <span className={`text-sm font-medium ${isSelected ? 'text-[#2563EB]' : 'text-[#475569]'}`}>{file}</span>
                          </div>
                        );
                      })}
                    </>
                  )}
                </div>
              </div>

              <div className="p-8 border-t border-[#F1F5F9] bg-[#F8FAFC] flex justify-between items-center">
                <span className="text-sm font-bold text-[#64748B]">
                  {selectedFiles.length} files selected
                </span>
                <div className="flex gap-3">
                  <button 
                    onClick={() => setModalOpen(false)}
                    className="px-6 py-2.5 rounded-xl text-sm font-bold text-[#64748B] hover:bg-[#F1F5F9] transition-colors"
                  >
                    Cancel
                  </button>
                  <button 
                    onClick={saveSelectedFiles}
                    disabled={saving}
                    className="bg-[#2563EB] text-white px-8 py-2.5 rounded-xl text-sm font-bold hover:bg-[#1D4ED8] transition-all shadow-lg shadow-blue-200 disabled:opacity-50 flex items-center gap-2"
                  >
                    {saving ? (
                      <>
                        <RefreshCw className="w-4 h-4 animate-spin" />
                        Saving...
                      </>
                    ) : (
                      'Update Integrity Check'
                    )}
                  </button>
                </div>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
