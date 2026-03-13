import express from 'express';
import { createServer as createViteServer } from 'vite';
import { google } from 'googleapis';
import SftpClient from 'ssh2-sftp-client';
import crypto from 'crypto';
import { GoogleGenAI } from "@google/genai";
import nodemailer from 'nodemailer';
import path from 'path';
import { fileURLToPath } from 'url';
import fs from 'fs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

console.log('Server starting...');
console.log('CWD:', process.cwd());
console.log('__dirname:', __dirname);

const genAI = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY || '' });

app.use(express.json());

// Helper to get Google Sheets client
async function getSheetsClient() {
  const credentials = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_CREDENTIALS || '{}');
  const auth = new google.auth.JWT({
    email: credentials.client_email,
    key: credentials.private_key,
    scopes: ['https://www.googleapis.com/auth/spreadsheets'],
  });
  return google.sheets({ version: 'v4', auth });
}

// Helper to find column index by name
function getColumnIndex(headers: string[], name: string) {
  return headers.indexOf(name);
}

async function analyzeFileForMalware(path: string, content: string) {
  if (!process.env.GEMINI_API_KEY) return null;
  
  try {
    const response = await genAI.models.generateContent({
      model: "gemini-3-flash-preview",
      contents: `Analyze the following file content for potential malware, backdoors, or malicious scripts. 
      File Path: ${path}
      Content:
      ${content.substring(0, 5000)} // Limit content size
      
      Provide a brief summary of your findings. If it looks suspicious, explain why.`,
    });
    return response.text;
  } catch (error) {
    console.error('Gemini Analysis Error:', error);
    return 'Analysis failed';
  }
}

async function recordAlert(siteName: string, status: string, details: any) {
  const sheets = await getSheetsClient();
  const spreadsheetId = process.env.GOOGLE_SHEET_ID!;

  // 1. Log to "Alerts" tab in Google Sheets
  try {
    const timestamp = new Date().toISOString().replace('T', ' ').split('.')[0];
    const alertRow = [
      timestamp,
      siteName,
      status,
      `Added: ${details.added?.length || 0}, Removed: ${details.removed?.length || 0}, Mismatches: ${details.mismatch?.length || 0}, Malware: ${details.malware_analysis?.length || 0}`,
      JSON.stringify(details.malware_analysis || [])
    ];

    await sheets.spreadsheets.values.append({
      spreadsheetId,
      range: 'Alerts!A:E',
      valueInputOption: 'RAW',
      requestBody: { values: [alertRow] },
    });
    console.log(`Alert recorded in Google Sheets for ${siteName}`);
  } catch (error: any) {
    console.warn('Could not write to Alerts tab. Make sure a tab named "Alerts" exists in your Google Sheet.');
  }

  // 2. Email Alert (SMTP)
  const host = process.env.SMTP_HOST;
  const port = parseInt(process.env.SMTP_PORT || '587');
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  const from = process.env.SMTP_FROM || user;

  if (host && user && pass) {
    try {
      const response = await sheets.spreadsheets.values.get({
        spreadsheetId,
        range: 'emails!A:A',
      });

      const rows = response.data.values;
      if (rows && rows.length > 0) {
        const recipients = rows.flat().filter(email => email && email.includes('@'));
        if (recipients.length > 0) {
          const transporter = nodemailer.createTransport({
            host,
            port,
            secure: port === 465,
            auth: { user, pass },
          });

          const subject = `⚠️ Security Alert: Issue detected on ${siteName}`;
          const text = `A security issue was detected during the automated scan of ${siteName}.\n\nStatus: ${status}\n\nDetails:\n- Added files: ${details.added?.length || 0}\n- Removed files: ${details.removed?.length || 0}\n- Checksum mismatches: ${details.mismatch?.length || 0}\n- Malware findings: ${details.malware_analysis?.length || 0}\n\nPlease check the dashboard for more information.`;

          await transporter.sendMail({
            from,
            to: recipients.join(', '),
            subject,
            text,
          });
          console.log(`Alert emails sent for ${siteName}`);
        }
      }
    } catch (error) {
      console.error('Failed to send email alert:', error);
    }
  }

  // 3. Optional: Webhook
  const webhookUrl = process.env.ALERT_WEBHOOK_URL;
  if (webhookUrl) {
    try {
      await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: `⚠️ **Security Alert: ${siteName}**\nStatus: ${status}\nDetails: ${details.added?.length} added, ${details.removed?.length} removed, ${details.mismatch?.length} mismatches.`,
          username: "Malware Scanner"
        })
      });
      console.log(`Webhook alert sent for ${siteName}`);
    } catch (error) {
      console.error('Webhook failed:', error);
    }
  }
}

// API Routes
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', env: process.env.NODE_ENV });
});

app.get('/test-root', (req, res) => {
  res.send('Server is alive and root test is working');
});
app.post('/api/test-connection', async (req, res) => {
  const site = req.body;
  const sftp = new SftpClient();
  try {
    await sftp.connect({
      host: site.ftp_host,
      port: parseInt(site.ftp_port) || 22,
      username: site.ftp_username,
      password: site.ftp_password,
      retries: 0,
      readyTimeout: 10000,
    });
    const list = await sftp.list(site.root_directory || '/');
    res.json({ success: true, message: `Connected successfully. Found ${list.length} items in root.` });
  } catch (error: any) {
    console.error('Test Connection Error:', error);
    res.status(500).json({ error: error.message });
  } finally {
    await sftp.end();
  }
});

app.get('/api/sites', async (req, res) => {
  try {
    const sheets = await getSheetsClient();
    const response = await sheets.spreadsheets.values.get({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: 'A1:Z', // Adjust range as needed
    });

    const rows = response.data.values;
    if (!rows || rows.length < 2) return res.json([]);

    const headers = rows[0];
    const sites = rows.slice(1).map((row, index) => {
      const site: any = { _row: index + 2 }; // Store row number for updates
      headers.forEach((header, i) => {
        site[header] = row[i] || '';
      });
      return site;
    });

    res.json(sites);
  } catch (error: any) {
    console.error('Fetch Sites Error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/scan/:rowIndex', async (req, res) => {
  const rowIndex = parseInt(req.params.rowIndex);
  const site = req.body;

  try {
    const result = await performScan(site);
    
    // Update the sheet with results
    const sheets = await getSheetsClient();
    const response = await sheets.spreadsheets.values.get({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: 'A1:1',
    });
    const headers = response.data.values?.[0] || [];

    const updates = [
      { header: 'Status', value: result.status },
      { header: 'Last check', value: new Date().toISOString().replace('T', ' ').split('.')[0] },
      { header: 'file list', value: JSON.stringify(result.files) },
      { header: 'Added files', value: JSON.stringify({ added: result.added, removed: result.removed }) },
      { header: 'files_to_check', value: JSON.stringify(result.files_to_check) },
      { header: 'malware_analysis', value: JSON.stringify(result.malware_analysis) }
    ];

    const values = new Array(headers.length).fill(null);
    updates.forEach(upd => {
      const idx = getColumnIndex(headers, upd.header);
      if (idx !== -1) values[idx] = upd.value;
    });

    // We only want to update specific cells, but for simplicity we update the whole row range
    // A better way is to use batchUpdate with specific cell ranges
    for (const upd of updates) {
      const idx = getColumnIndex(headers, upd.header);
      if (idx !== -1) {
        const colLetter = String.fromCharCode(65 + idx);
        await sheets.spreadsheets.values.update({
          spreadsheetId: process.env.GOOGLE_SHEET_ID!,
          range: `${colLetter}${rowIndex}`,
          valueInputOption: 'RAW',
          requestBody: { values: [[upd.value]] },
        });
      } else {
        console.warn(`Column "${upd.header}" not found in Google Sheet. Skipping update.`);
      }
    }

    res.json(result);
  } catch (error: any) {
    console.error('Scan Error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/list-directory', async (req, res) => {
  const { site, path } = req.body;
  const sftp = new SftpClient();
  try {
    await sftp.connect({
      host: site.ftp_host,
      port: parseInt(site.ftp_port) || 22,
      username: site.ftp_username,
      password: site.ftp_password,
    });

    const list = await sftp.list(path || '/');
    const directories = list.filter(item => item.type === 'd').map(item => item.name);
    const files = list.filter(item => item.type === '-').map(item => item.name);

    res.json({ directories, files });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  } finally {
    await sftp.end();
  }
});

app.post('/api/view-file', async (req, res) => {
  const { site, path } = req.body;
  const sftp = new SftpClient();
  try {
    await sftp.connect({
      host: site.ftp_host,
      port: parseInt(site.ftp_port) || 22,
      username: site.ftp_username,
      password: site.ftp_password,
    });

    const buffer = await sftp.get(path);
    res.json({ content: buffer.toString('utf8') });
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  } finally {
    await sftp.end();
  }
});

app.post('/api/get-checksums', async (req, res) => {
  const { site, files } = req.body;
  const sftp = new SftpClient();
  try {
    await sftp.connect({
      host: site.ftp_host,
      port: parseInt(site.ftp_port) || 22,
      username: site.ftp_username,
      password: site.ftp_password,
    });

    const results = [];
    for (const file of files) {
      try {
        const buffer = await sftp.get(file.path) as Buffer;
        const hash = crypto.createHash('sha256').update(buffer).digest('hex');
        results.push({ path: file.path, checksum: hash, status: 'ok' });
      } catch (e) {
        results.push({ path: file.path, checksum: '', status: 'error: unable to read' });
      }
    }

    res.json(results);
  } catch (error: any) {
    res.status(500).json({ error: error.message });
  } finally {
    await sftp.end();
  }
});

async function performScan(site: any) {
  const protocol = (site.file_protocol || '').toUpperCase();
  const host = site.ftp_host;
  const port = parseInt(site.ftp_port) || 22;
  const user = site.ftp_username;
  const pass = site.ftp_password;
  const rootDir = site.root_directory || '/';

  if (protocol !== 'SFTP') throw new Error('Only SFTP is supported in this version');

  const sftp = new SftpClient();
  try {
    await sftp.connect({ host, port, username: user, password: pass });

    // Step 1: Checksums
    let filesToCheck = [];
    try {
      filesToCheck = JSON.parse(site.files_to_check || '[]');
    } catch (e) { filesToCheck = []; }

    const checksumMismatches = [];
    const malwareFindings = [];

    if (Array.isArray(filesToCheck)) {
      for (let i = 0; i < filesToCheck.length; i++) {
        const file = filesToCheck[i];
        try {
          const buffer = await sftp.get(file.path) as Buffer;
          const actual = crypto.createHash('sha256').update(buffer).digest('hex');
          if (file.checksum && actual !== file.checksum) {
            file.status = 'mismatch';
            checksumMismatches.push(file.path);

            // Analyze modified scripts
            if (file.path.endsWith('.php') || file.path.endsWith('.js') || file.path.endsWith('.html')) {
              const analysis = await analyzeFileForMalware(file.path, buffer.toString('utf8'));
              if (analysis) malwareFindings.push({ path: file.path, analysis });
            }
          } else {
            // Analyze if it's the first time we see this file or it was just approved (checksum was empty)
            if (!file.checksum && (file.path.endsWith('.php') || file.path.endsWith('.js') || file.path.endsWith('.html'))) {
              const analysis = await analyzeFileForMalware(file.path, buffer.toString('utf8'));
              if (analysis) malwareFindings.push({ path: file.path, analysis });
            }
            file.checksum = actual;
            file.status = 'ok';
          }
        } catch (e) {
          file.status = 'error: unable to read';
        }
      }
    }

    // Step 2: File List
    let confirmedFiles: string[] = [];
    try {
      confirmedFiles = JSON.parse(site['confirmed file list'] || '[]');
    } catch (e) { confirmedFiles = []; }

    let baseline = confirmedFiles;
    // If no files have been confirmed yet, use the last known 'file list' as baseline
    if (baseline.length === 0) {
      try {
        baseline = JSON.parse(site['file list'] || '[]');
      } catch (e) { baseline = []; }
    }
    
    // List files in the root directory only (non-recursive)
    const list = await sftp.list(rootDir);
    const currentFiles = list
      .filter(item => item.type === '-')
      .map(item => rootDir.endsWith('/') ? `${rootDir}${item.name}` : `${rootDir}/${item.name}`)
      .sort();
    
    let status = 'no changes';
    let added: string[] = [];
    let removed: string[] = [];
    
    if (baseline.length > 0) {
      added = currentFiles.filter(f => !baseline.includes(f));
      removed = baseline.filter(f => !currentFiles.includes(f));
      
      if (added.length > 0 || removed.length > 0) {
        status = `changed: +${added.length} / -${removed.length}`;

        // Only analyze new scripts if the total number of added files is small (< 10)
        if (added.length > 0 && added.length < 10) {
          for (const newFile of added) {
            if (newFile.endsWith('.php') || newFile.endsWith('.js')) {
              try {
                const buffer = await sftp.get(newFile) as Buffer;
                const analysis = await analyzeFileForMalware(newFile, buffer.toString('utf8'));
                if (analysis) malwareFindings.push({ path: newFile, analysis });
              } catch (e) {}
            }
          }
        } else if (added.length >= 10) {
          status += ` | skip auto-analysis (too many changes)`;
        }
      }
    } else if (currentFiles.length > 0) {
      status = `initial scan: ${currentFiles.length} files`;
    }

    if (checksumMismatches.length > 0) {
      status += ` | checksum mismatch: ${checksumMismatches.length}`;
    }

    if (malwareFindings.length > 0) {
      status += ` | malware detected: ${malwareFindings.length}`;
    }

    return {
      url: site.WebSites,
      count: currentFiles.length,
      files: currentFiles,
      confirmed_files: baseline, // Return what we compared against
      status,
      added,
      removed,
      mismatch: checksumMismatches,
      files_to_check: filesToCheck,
      malware_analysis: malwareFindings
    };
  } finally {
    await sftp.end();
  }
}

app.post('/api/confirm-file', async (req, res) => {
  try {
    const { row, path, type } = req.body; // type: 'added' or 'removed'
    const sheets = await getSheetsClient();
    
    // Fetch the current row to get the latest confirmed list
    const response = await sheets.spreadsheets.values.get({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: `A${row}:Z${row}`,
    });
    
    const headerResponse = await sheets.spreadsheets.values.get({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: 'A1:Z1',
    });
    
    const headers = headerResponse.data.values?.[0] || [];
    const rowData = response.data.values?.[0] || [];
    
    const confirmedIdx = getColumnIndex(headers, 'confirmed file list');
    if (confirmedIdx === -1) throw new Error('Column "confirmed file list" not found');
    
    let confirmed: string[] = [];
    try {
      confirmed = JSON.parse(rowData[confirmedIdx] || '[]');
    } catch (e) { confirmed = []; }

    if (type === 'removed') {
      confirmed = confirmed.filter(f => f !== path);
    } else {
      if (!confirmed.includes(path)) {
        confirmed.push(path);
      }
    }

    const colLetter = String.fromCharCode(65 + confirmedIdx);
    await sheets.spreadsheets.values.update({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: `${colLetter}${row}`,
      valueInputOption: 'RAW',
      requestBody: { values: [[JSON.stringify(confirmed)]] },
    });

    res.json({ success: true, confirmed });
  } catch (err: any) {
    console.error('Confirm File Error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Automated Cron Endpoint
app.get('/api/cron/scan', async (req, res) => {
  console.log('Starting automated daily scan...');
  try {
    const sheets = await getSheetsClient();
    const response = await sheets.spreadsheets.values.get({
      spreadsheetId: process.env.GOOGLE_SHEET_ID!,
      range: 'A1:Z',
    });

    const rows = response.data.values;
    if (!rows || rows.length < 2) return res.json({ message: 'No sites to scan' });

    const headers = rows[0];
    const sites = rows.slice(1).map((row, index) => {
      const site: any = { _row: index + 2 };
      headers.forEach((header, i) => {
        site[header] = row[i] || '';
      });
      return site;
    });

    const results = [];
    for (const site of sites) {
      console.log(`Scanning ${site.WebSites}...`);
      try {
        const result = await performScan(site);
        
        // Update the sheet
        const updates = [
          { header: 'Status', value: result.status },
          { header: 'Last check', value: new Date().toISOString().replace('T', ' ').split('.')[0] },
          { header: 'file list', value: JSON.stringify(result.files) },
          { header: 'Added files', value: JSON.stringify({ added: result.added, removed: result.removed }) },
          { header: 'files_to_check', value: JSON.stringify(result.files_to_check) },
          { header: 'malware_analysis', value: JSON.stringify(result.malware_analysis) }
        ];

        for (const upd of updates) {
          const idx = getColumnIndex(headers, upd.header);
          if (idx !== -1) {
            const colLetter = String.fromCharCode(65 + idx);
            await sheets.spreadsheets.values.update({
              spreadsheetId: process.env.GOOGLE_SHEET_ID!,
              range: `${colLetter}${site._row}`,
              valueInputOption: 'RAW',
              requestBody: { values: [[upd.value]] },
            });
          }
        }

        // Send email alert if an issue is detected
        const isIssue = result.added.length > 0 || 
                        result.removed.length > 0 || 
                        result.mismatch.length > 0 || 
                        result.malware_analysis.length > 0;
        
        if (isIssue) {
          await recordAlert(site.WebSites, result.status, result);
        }

        results.push({ site: site.WebSites, status: 'success' });
      } catch (err: any) {
        console.error(`Failed to scan ${site.WebSites}:`, err.message);
        results.push({ site: site.WebSites, status: 'failed', error: err.message });
      }
    }

    res.json({ message: 'Automated scan completed', results });
  } catch (error: any) {
    console.error('Cron Scan Error:', error);
    res.status(500).json({ error: error.message });
  }
});

// Vite middleware for development
console.log('Environment:', process.env.NODE_ENV);
const distPath = path.resolve(process.cwd(), 'dist');
const hasDist = fs.existsSync(distPath);

if (hasDist) {
  console.log('Starting in production mode (dist found)');
  console.log('Serving static files from:', distPath);
  app.use(express.static(distPath));
  app.get('*', (req, res) => {
    console.log('Wildcard route hit for:', req.url);
    res.sendFile(path.join(distPath, 'index.html'), (err) => {
      if (err) {
        console.error('Error sending index.html:', err);
        res.status(500).send(err.message);
      }
    });
  });
} else {
  console.log('Starting in development mode (no dist found)');
  const vite = await createViteServer({
    server: { middlewareMode: true },
    appType: 'spa',
  });
  app.use(vite.middlewares);
}

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
