        const { useState, useEffect, useRef, useMemo } = React;

        // Sample Preloaded Phishing & Legitimate Emails for instant demonstration
        const SAMPLE_EMAILS = {
            phishing_paypal: {
                id: 'SAMPLE-001',
                name: '🚨 Phishing: PayPal Account Suspension Alert',
                filename: 'paypal_urgent_action_required.eml',
                raw: `From: "PayPal Security Team" <security-notice@paypa1-verify-account.com>
To: target-user@company.org
Subject: URGENT: Your PayPal Account Has Been Suspended!
Date: Mon, 22 Sep 2026 14:22:10 +0000
Message-ID: <20260922142210.89123@paypa1-verify-account.com>
Reply-To: support@paypa1-verify-account.com
Return-Path: bounce@paypa1-verify-account.com
Authentication-Results: mx.company.org; spf=fail (sender IP 192.0.2.45 is not authorized) smtp.mailfrom=bounce@paypa1-verify-account.com; dkim=fail header.i=@paypa1-verify-account.com; dmarc=fail (p=reject) header.from=paypal.com
Content-Type: multipart/mixed; boundary="----=_NextPart_000_01D9"

------=_NextPart_000_01D9
Content-Type: text/html; charset="UTF-8"

<html>
<body>
<p>Dear Valued Customer,</p>
<p>We detected unauthorized login attempts on your PayPal account from IP address 185.220.101.5. To prevent fraud, <b>your account has been temporarily restricted</b>.</p>
<p>You must verify your identity within 24 hours or your funds will be frozen permanently.</p>
<p><a href="http://192.168.1.102/paypal-login/verify.php?token=9382103" style="background-color: #0070ba; color: white; padding: 12px 20px; text-decoration: none; border-radius: 4px; display: inline-block;">Verify PayPal Account Now</a></p>
<p>Alternatively update your banking credentials directly here: <a href="http://paypa1-verify-account.com/login">http://paypa1-verify-account.com/login</a></p>
<p>Thank you,<br>PayPal Fraud Prevention Department</p>
</body>
</html>

------=_NextPart_000_01D9
Content-Type: application/x-msdownload; name="Account_Security_Verification_Guide.pdf.exe"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="Account_Security_Verification_Guide.pdf.exe"

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
------=_NextPart_000_01D9--`
            },
            phishing_ceo: {
                id: 'SAMPLE-002',
                name: '⚠️ Spear-Phishing: Urgent CEO Gift Card Request',
                filename: 'urgent_ceo_wire_request.eml',
                raw: `From: "Robert Vance (CEO)" <robert.vance.ceo@cornpany-executive.com>
To: finance-dept@company.org
Subject: Immediate Confidential Task - Require Urgent Gift Card Purchase
Date: Tue, 23 Sep 2026 09:15:00 +0000
Message-ID: <994821.83120@cornpany-executive.com>
Reply-To: personal-vance99@gmail.com
Return-Path: robert.vance.ceo@cornpany-executive.com
Authentication-Results: mx.company.org; spf=softfail; dkim=none; dmarc=fail
Content-Type: text/plain; charset="UTF-8"

Hi Team,

I am currently in an urgent board meeting and cannot talk on the phone. I need you to immediately process $2,500 in Apple Gift Cards for our annual client appreciation event today.

Please purchase them right away and reply with the claim codes attached. I will send the corporate accounting expense codes as soon as I exit the meeting.

Treat this with top priority and confidentiality.

Thanks,
Robert Vance
Chief Executive Officer
Company Corp`
            },
            legitimate_newsletter: {
                id: 'SAMPLE-003',
                name: '✅ Safe: Company Quarterly Newsletter',
                filename: 'internal_newsletter_q3.eml',
                raw: `From: "Global Communications" <newsletter@company.org>
To: all-staff@company.org
Subject: Quarterly Internal Update - Q3 2026 Townhall Highlights
Date: Wed, 24 Sep 2026 11:00:00 +0000
Message-ID: <0100018ab391.company.org>
Reply-To: newsletter@company.org
Return-Path: bounce@company.org
Authentication-Results: mx.company.org; spf=pass (google.com: domain of bounce@company.org designates 209.85.220.41 as permitted sender) smtp.mailfrom=bounce@company.org; dkim=pass header.i=@company.org; dmarc=pass (p=reject) header.from=company.org
Content-Type: text/html; charset="UTF-8"

<html>
<body style="font-family: Arial, sans-serif;">
<h2 style="color: #0d9488;">Quarterly Staff Updates - Q3 2026</h2>
<p>Hello Everyone,</p>
<p>Thank you for joining our Q3 All-Hands meeting yesterday! If you missed the live stream, you can view the recorded session and slide deck on our secure employee portal.</p>
<p><a href="https://portal.company.org/townhall-q3-recording">Watch Q3 Townhall Recording</a></p>
<p>Best regards,<br>Corporate Communications Team</p>
</body>
</html>`
            }
        };

        // ============================================================
        // API access
        // ============================================================
        // The dashboard is a client of the PhishShield API. It does not
        // score emails itself (a second scorer produced verdicts that
        // differed from the backend) and it does not keep its own copy of
        // the records. Everything below is answered by the server.
        async function apiRequest(path, options = {}) {
            const response = await fetch(path, {
                credentials: 'include',
                ...options,
                headers: {
                    ...(options.body && !(options.body instanceof FormData)
                        ? { 'Content-Type': 'application/json' }
                        : {}),
                    ...(options.headers || {})
                }
            });

            const text = await response.text();
            let data = null;
            if (text) {
                try { data = JSON.parse(text); } catch (e) { data = null; }
            }

            if (!response.ok) {
                const error = new Error(
                    (data && data.error) || ('Request failed with status ' + response.status)
                );
                error.status = response.status;
                throw error;
            }

            return data;
        }

        function shortId(id) {
            return String(id || '').slice(0, 8);
        }

        function extractDomain(input) {
            const value = String(input || '').trim();
            if (!value) return '';
            try {
                const withScheme = /^[a-z]+:\/\//i.test(value) ? value : 'http://' + value;
                return new URL(withScheme).hostname.toLowerCase();
            } catch (e) {
                return value.split('/')[0].split(':')[0].toLowerCase();
            }
        }

        let googleScript;
        function loadGoogleScript() {
            if (window.google?.accounts?.id) return Promise.resolve();
            if (!googleScript) {
                googleScript = new Promise((resolve, reject) => {
                    const script = document.createElement('script');
                    script.src = 'https://accounts.google.com/gsi/client';
                    script.async = true;
                    script.onload = resolve;
                    script.onerror = () => {
                        googleScript = null;
                        script.remove();
                        reject(new Error('Could not load Google sign-in.'));
                    };
                    document.head.appendChild(script);
                });
            }
            return googleScript;
        }

        function GoogleSignIn({ onCredential }) {
            const button = useRef(null);
            const [state, setState] = useState('loading');
            useEffect(() => {
                let active = true;
                async function initialize() {
                    try {
                        const { clientId } = await apiRequest('/api/auth/google/config');
                        if (!active || !clientId) return;
                        await loadGoogleScript();
                        if (!active) return;
                        window.google.accounts.id.initialize({
                            client_id: clientId,
                            callback: result => { if (active) onCredential(result.credential); }
                        });
                        window.google.accounts.id.renderButton(button.current, {
                            type: 'standard', theme: 'outline', size: 'large', text: 'continue_with',
                            shape: 'pill', width: 260
                        });
                        setState('ready');
                    } catch {
                        if (active) setState('unavailable');
                    }
                }
                initialize();
                return () => { active = false; };
            }, []);
            return (
                <div className={state === 'loading' ? 'invisible h-0 overflow-hidden' : 'mt-5'}>
                    {state === 'unavailable' ? (
                        <p className="text-center text-xs text-gray-400">Google sign-in unavailable. Use your password or reload.</p>
                    ) : (
                        <>
                            <div className="flex items-center gap-3 mb-4 text-xs text-gray-400">
                                <span className="flex-1 border-t border-gray-600" />or<span className="flex-1 border-t border-gray-600" />
                            </div>
                            <div className="flex justify-center" ref={button}></div>
                            <p className="mt-3 text-center text-xs text-gray-400">
                                New here? Continue with Google to create an analyst account instantly.
                                Use a verified Gmail or Google Workspace address.
                            </p>
                        </>
                    )}
                </div>
            );
        }

        function LoginScreen({ darkMode, loginForm, setLoginForm, loginError, loginBusy, onSubmit, onGoogle }) {
            return (
                <div className={`min-h-screen flex items-center justify-center px-4 ${darkMode ? 'bg-gray-950 text-gray-100' : 'bg-gray-50 text-gray-900'}`}>
                    <div className={`w-full max-w-md rounded-2xl border p-8 shadow-xl ${darkMode ? 'bg-gray-900/70 border-gray-800' : 'bg-white border-gray-200'}`}>
                        <div className="flex items-center gap-3 mb-6">
                            <div className="w-11 h-11 rounded-xl bg-gradient-to-tr from-teal-500 to-cyan-500 flex items-center justify-center">
                                <i className="fas fa-shield-halved text-gray-950 text-xl"></i>
                            </div>
                            <div>
                                <h1 className="text-xl font-extrabold">PhishShield</h1>
                                <p className="text-xs text-gray-400">Sign in to the forensic analysis console</p>
                            </div>
                        </div>

                        <form onSubmit={onSubmit} className="space-y-4">
                            <div>
                                <label className="block text-xs font-semibold text-gray-400 mb-1.5" htmlFor="login-email">Email</label>
                                <input
                                    id="login-email"
                                    type="email"
                                    autoComplete="username"
                                    required
                                    value={loginForm.email}
                                    onChange={(e) => setLoginForm({ ...loginForm, email: e.target.value })}
                                    className={`w-full px-3.5 py-2.5 rounded-xl border text-sm ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-100' : 'bg-white border-gray-300'}`}
                                    placeholder="you@example.com"
                                />
                            </div>
                            <div>
                                <label className="block text-xs font-semibold text-gray-400 mb-1.5" htmlFor="login-password">Password</label>
                                <input
                                    id="login-password"
                                    type="password"
                                    autoComplete="current-password"
                                    required
                                    value={loginForm.password}
                                    onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })}
                                    className={`w-full px-3.5 py-2.5 rounded-xl border text-sm ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-100' : 'bg-white border-gray-300'}`}
                                    placeholder="Your password"
                                />
                            </div>

                            {loginError && (
                                <div className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/30 text-xs text-rose-300">
                                    <i className="fas fa-circle-exclamation mr-2"></i>{loginError}
                                </div>
                            )}

                            <button
                                type="submit"
                                disabled={loginBusy}
                                className="w-full px-4 py-2.5 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-sm transition-all disabled:opacity-60 disabled:cursor-not-allowed"
                            >
                                {loginBusy ? 'Signing in...' : 'Sign in'}
                            </button>
                        </form>

                        <GoogleSignIn onCredential={onGoogle} />
                        <p className="mt-5 text-[11px] text-gray-500 leading-relaxed">
                            Your session ends when you sign out, your password changes or your account is deactivated.
                        </p>
                    </div>
                </div>
            );
        }
        function App() {
            // Dark Mode State
            const [darkMode, setDarkMode] = useState(true);

            // App Navigation Tab
            const [activeTab, setActiveTab] = useState('dashboard'); // 'dashboard', 'analyzer', 'history', 'intel', 'admin', 'deployment'

            /*
             * Session state. The dashboard used to pretend that everybody was
             * signed in as an administrator, so the API was never called and
             * the screens showed invented data (F-03).
             */
            const [session, setSession] = useState({ state: 'loading', user: null });
            const [loginForm, setLoginForm] = useState({ email: '', password: '' });
            const [loginError, setLoginError] = useState('');
            const [loginBusy, setLoginBusy] = useState(false);

            // Investigation Records History (loaded from the server)
            const [investigations, setInvestigations] = useState([]);
            const [historyLoading, setHistoryLoading] = useState(false);

            // Current Active Analysis State
            const [currentAnalysis, setCurrentAnalysis] = useState(null);
            const [isAnalyzing, setIsAnalyzing] = useState(false);
            const [dragActive, setDragActive] = useState(false);
            const [pastedContent, setPastedContent] = useState('');

            // Filter and Search for History Tab
            const [historySearch, setHistorySearch] = useState('');
            const [historyFilter, setHistoryFilter] = useState('ALL');

            // Quick Threat Intel Search State
            const [intelQuery, setIntelQuery] = useState('');
            const [intelResult, setIntelResult] = useState(null);
            const [isIntelLoading, setIsIntelLoading] = useState(false);

            // Toast Message Notification State
            const [toast, setToast] = useState(null);

            // Gmail integration state
            const [gmailStatus, setGmailStatus] = useState({
                activeCount: null,
                loading: true,
                token: ''
            });
            const gmailRequest = useRef(0);
            const [gmailConnecting, setGmailConnecting] = useState(false);

            // Admin Center state
            const [adminUsers, setAdminUsers] = useState([]);
            const [adminLoading, setAdminLoading] = useState(false);
            const [adminError, setAdminError] = useState('');
            const [newUser, setNewUser] = useState({ name: '', email: '', password: '', role: 'ANALYST' });

            // The real deployment files (Source & Deploy tab)
            const [deploymentFiles, setDeploymentFiles] = useState({ files: [], loading: false, error: '' });

            const user = session.user || { name: '', email: '', role: 'ANALYST' };

            const showToast = (message, type = 'info') => {
                setToast({ message, type });
                setTimeout(() => setToast(null), 4000);
            };

            // -------------------------------------------------- session
            const loadSession = async () => {
                try {
                    const data = await apiRequest('/api/auth/me');
                    setSession({ state: 'authenticated', user: data.user });
                    return data.user;
                } catch (err) {
                    setSession({ state: 'anonymous', user: null });
                    return null;
                }
            };

            const signIn = async (path, body, headers = {}) => {
                setLoginBusy(true);
                setLoginError('');
                try {
                    const data = await apiRequest(path, {
                        method: 'POST',
                        headers,
                        body: JSON.stringify(body)
                    });
                    setSession({ state: 'authenticated', user: data.user });
                    setLoginForm({ email: '', password: '' });
                    // Never keep a tab of the previous account open (F-03).
                    setActiveTab('dashboard');
                    showToast('Signed in as ' + data.user.email, 'success');
                    // The session effect loads both views once.
                } catch (err) {
                    setLoginError(err.message || 'Sign in failed');
                } finally {
                    setLoginBusy(false);
                }
            };

            const handleLogout = async () => {
                try {
                    await apiRequest('/api/auth/logout', { method: 'POST' });
                } catch (err) {
                    console.error('Logout failed:', err);
                }
                setSession({ state: 'anonymous', user: null });
                setInvestigations([]);
                setCurrentAnalysis(null);
                setActiveTab('dashboard');
                showToast('Signed out.', 'info');
            };

            // ------------------------------------------------ investigations
            const loadInvestigations = async () => {
                setHistoryLoading(true);
                try {
                    const data = await apiRequest('/api/investigations');
                    setInvestigations(Array.isArray(data.investigations) ? data.investigations : []);
                } catch (err) {
                    console.error('Loading the investigations failed:', err);
                    if (err.status === 401) {
                        setSession({ state: 'anonymous', user: null });
                    }
                } finally {
                    setHistoryLoading(false);
                }
            };

            const deleteInvestigation = async (id) => {
                try {
                    await apiRequest('/api/investigations/' + encodeURIComponent(id), { method: 'DELETE' });
                    setInvestigations(prev => prev.filter(i => i.id !== id));
                    if (currentAnalysis && currentAnalysis.id === id) setCurrentAnalysis(null);
                    showToast('Investigation deleted.', 'info');
                } catch (err) {
                    showToast(err.message || 'Failed to delete the investigation.', 'error');
                }
            };

            /*
             * The analysis is performed by the server. The browser used to run
             * a second, divergent copy of the risk engine, which produced
             * different scores for the same email (F-20).
             */
            const analyzeRawEmail = async (raw) => {
                const data = await apiRequest('/api/v1/analyze-text', {
                    method: 'POST',
                    body: JSON.stringify({ raw })
                });

                const investigation = data.investigation;
                setInvestigations(prev => [investigation, ...prev]);
                setCurrentAnalysis(investigation);
                setActiveTab('analyzer');
                showToast(
                    'Investigation ' + shortId(investigation.id) + ' created. Risk score: ' +
                    investigation.scoring.score + '/100',
                    investigation.scoring.score >= 50 ? 'warning' : 'success'
                );
                return investigation;
            };

            const analyzeUploadedFile = async (file) => {
                const form = new FormData();
                form.append('emailFile', file);
                const data = await apiRequest('/api/v1/analyze-eml', {
                    method: 'POST',
                    body: form
                });

                const investigation = data.investigation;
                setInvestigations(prev => [investigation, ...prev]);
                setCurrentAnalysis(investigation);
                setActiveTab('analyzer');
                showToast(
                    'Investigation ' + shortId(investigation.id) + ' created. Risk score: ' +
                    investigation.scoring.score + '/100',
                    investigation.scoring.score >= 50 ? 'warning' : 'success'
                );
                return investigation;
            };

            const handleAnalyzeText = async (emlText) => {
                if (!emlText || !emlText.trim()) {
                    showToast('Please provide a valid .eml raw email text or file.', 'error');
                    return;
                }
                setIsAnalyzing(true);
                try {
                    await analyzeRawEmail(emlText);
                } catch (err) {
                    console.error('Analysis failed:', err);
                    if (err.status === 401) {
                        setSession({ state: 'anonymous', user: null });
                        showToast('Your session expired. Please sign in again.', 'error');
                        return;
                    }
                    showToast(err.message || 'The server could not analyze this email.', 'error');
                } finally {
                    setIsAnalyzing(false);
                }
            };

            const handleAnalyzeFile = async (file) => {
                if (!file) return;
                setIsAnalyzing(true);
                try {
                    await analyzeUploadedFile(file);
                } catch (err) {
                    console.error('Analysis failed:', err);
                    if (err.status === 401) {
                        setSession({ state: 'anonymous', user: null });
                        showToast('Your session expired. Please sign in again.', 'error');
                        return;
                    }
                    showToast(err.message || 'The server could not analyze this file.', 'error');
                } finally {
                    setIsAnalyzing(false);
                }
            };

            // Drag and drop event handlers
            const handleDrop = async (e) => {
                e.preventDefault();
                setDragActive(false);
                const file = e.dataTransfer.files && e.dataTransfer.files[0];
                if (!file) return;
                if (!file.name.endsWith('.eml') && !file.name.endsWith('.txt') && file.type !== 'message/rfc822') {
                    showToast('Please upload a valid .eml file format.', 'warning');
                    return;
                }
                await handleAnalyzeFile(file);
            };

            // ------------------------------------------------ threat intel
            const handleRunIntelLookup = async (query) => {
                const target = (query || intelQuery).trim();
                if (!target) {
                    showToast('Please enter a domain or URL for threat intelligence lookup.', 'warning');
                    return;
                }

                setIsIntelLoading(true);
                setIntelResult(null);

                try {
                    const domain = extractDomain(target);
                    const data = await apiRequest('/api/intel/domain?domain=' + encodeURIComponent(domain));

                    const vt = data.virustotal || {};
                    const vtStats = (vt.data && vt.data.attributes && vt.data.attributes.last_analysis_stats) || {};
                    const vtTags = (vt.data && vt.data.attributes && vt.data.attributes.tags) || [];
                    const vtReputation = vt.data && vt.data.attributes ? vt.data.attributes.reputation : null;

                    const us = data.urlscan || {};
                    const usResult = (us.data && us.data.results && us.data.results[0]) || null;
                    const usOverall = (usResult && usResult.verdicts && usResult.verdicts.overall) || {};
                    const usPage = (usResult && usResult.page) || {};

                    setIntelResult({
                        query: domain,
                        timestamp: new Date().toLocaleString(),
                        virustotal: {
                            status: vt.status || 'UNKNOWN',
                            malicious: vtStats.malicious || 0,
                            suspicious: vtStats.suspicious || 0,
                            harmless: vtStats.harmless || 0,
                            undetected: vtStats.undetected || 0,
                            reputation: vtReputation,
                            tags: vtTags
                        },
                        urlscan: {
                            status: us.status || 'UNKNOWN',
                            verdict: usOverall.malicious ? 'MALICIOUS' : (usResult ? 'CLEAN' : 'NO_RESULTS'),
                            score: usOverall.score || 0,
                            primaryIP: usPage.ip || 'n/a',
                            country: usPage.country || 'n/a',
                            title: usPage.title || ''
                        }
                    });
                } catch (err) {
                    console.error('Threat intel lookup failed:', err);
                    if (err.status === 401) {
                        setSession({ state: 'anonymous', user: null });
                        showToast('Your session expired. Please sign in again.', 'error');
                        return;
                    }
                    showToast(err.message || 'The threat intelligence lookup failed.', 'error');
                } finally {
                    setIsIntelLoading(false);
                }
            };

            // ------------------------------------------------ gmail
            const loadGmailConnections = async () => {
                const request = ++gmailRequest.current;
                setGmailStatus(previous => ({ ...previous, loading: true, error: '' }));
                for (const delay of [0, 1500, 5000]) {
                    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
                    if (request !== gmailRequest.current) return;
                    try {
                        const data = await apiRequest('/api/integrations/gmail/connections', { cache: 'no-store' });
                        if (request !== gmailRequest.current) return;
                        if (!Number.isInteger(data?.activeCount) || data.activeCount < 0) {
                            throw new Error('Missing Gmail status');
                        }
                        setGmailStatus(previous => ({
                            activeCount: data.activeCount, loading: false,
                            token: data.activeCount ? previous.token : ''
                        }));
                        return;
                    } catch (err) {
                        if (request !== gmailRequest.current) return;
                        if (err.status === 401) {
                            setLoginError('Your dashboard session expired. Sign in again to check Gmail.');
                            setSession({ state: 'anonymous', user: null });
                            return;
                        }
                        if (err.status && err.status < 500) break;
                    }
                }
                setGmailStatus(previous => ({
                    ...previous, loading: false, error: 'Gmail status unavailable. Try again shortly.'
                }));
            };

            const connectGmail = async () => {
                setGmailConnecting(true);
                try {
                    const request = ++gmailRequest.current;
                    const data = await apiRequest('/api/integrations/gmail/connect', { method: 'POST' });
                    if (request !== gmailRequest.current) return;
                    if (!data.token) throw new Error('The server did not return a connection token.');
                    setGmailStatus({ activeCount: (gmailStatus.activeCount || 0) + 1, loading: false, token: data.token });
                    showToast('Gmail connection token generated. Copy it and paste it into the PhishShield Gmail add-on.', 'success');
                } catch (err) {
                    console.error('Gmail connection error:', err);
                    showToast(err.message || 'Failed to connect Gmail.', 'error');
                } finally {
                    setGmailConnecting(false);
                }
            };

            const revokeGmail = async () => {
                if (!confirm('Disconnect PhishShield from the Gmail add-on? All Gmail connection tokens of this account will be revoked.')) {
                    return;
                }

                setGmailConnecting(true);
                try {
                    const request = ++gmailRequest.current;
                    await apiRequest('/api/integrations/gmail/revoke', { method: 'POST' });
                    if (request !== gmailRequest.current) return;
                    setGmailStatus({ activeCount: 0, loading: false, token: '' });
                    showToast('Gmail connections revoked.', 'success');
                } catch (err) {
                    console.error('Gmail revoke error:', err);
                    showToast(err.message || 'Failed to revoke the Gmail connection.', 'error');
                } finally {
                    setGmailConnecting(false);
                }
            };

            const copyGmailToken = async () => {
                if (!gmailStatus.token) return;
                try {
                    await navigator.clipboard.writeText(gmailStatus.token);
                    showToast('Gmail connection token copied to clipboard.', 'success');
                } catch (err) {
                    showToast('Copy failed. Select and copy the token manually.', 'warning');
                }
            };

            // ------------------------------------------------ admin
            const loadAdminUsers = async () => {
                setAdminLoading(true);
                setAdminError('');
                try {
                    const data = await apiRequest('/api/admin/users');
                    setAdminUsers(Array.isArray(data.users) ? data.users : []);
                } catch (err) {
                    setAdminError(err.message || 'Failed to load the accounts.');
                } finally {
                    setAdminLoading(false);
                }
            };

            const createUser = async (e) => {
                e.preventDefault();
                setAdminError('');
                try {
                    await apiRequest('/api/admin/users', {
                        method: 'POST',
                        body: JSON.stringify(newUser)
                    });
                    setNewUser({ name: '', email: '', password: '', role: 'ANALYST' });
                    showToast('Account created.', 'success');
                    await loadAdminUsers();
                } catch (err) {
                    setAdminError(err.message || 'Failed to create the account.');
                }
            };

            const updateUser = async (id, changes) => {
                setAdminError('');
                try {
                    await apiRequest('/api/admin/users/' + encodeURIComponent(id), {
                        method: 'PATCH',
                        body: JSON.stringify(changes)
                    });
                    showToast('Account updated.', 'success');
                    await loadAdminUsers();
                } catch (err) {
                    setAdminError(err.message || 'Failed to update the account.');
                }
            };

            // ------------------------------------------------ deployment files
            const loadDeploymentFiles = async () => {
                setDeploymentFiles({ files: [], loading: true, error: '' });
                try {
                    const data = await apiRequest('/api/admin/deployment-files');
                    setDeploymentFiles({
                        files: Array.isArray(data.files) ? data.files : [],
                        loading: false,
                        error: ''
                    });
                } catch (err) {
                    setDeploymentFiles({ files: [], loading: false, error: err.message || 'Failed to read the deployment files.' });
                }
            };

            // Toggle Dark / Light Theme
            useEffect(() => {
                if (darkMode) {
                    document.documentElement.classList.add('dark');
                } else {
                    document.documentElement.classList.remove('dark');
                }
            }, [darkMode]);

            // Restore the session and load the real records.
            useEffect(() => {
                loadSession();
            }, []);

            useEffect(() => {
                if (session.state !== 'authenticated') {
                    setGmailStatus({ activeCount: null, loading: true, token: '' });
                    setGmailConnecting(false);
                    return;
                }
                loadInvestigations();
                loadGmailConnections();
                return () => { gmailRequest.current++; };
            }, [session.state, session.user?.id]);

            useEffect(() => {
                if (activeTab === 'admin' && session.user && session.user.role === 'ADMIN') {
                    loadAdminUsers();
                }
            }, [activeTab, session.state]);

            useEffect(() => {
                if (activeTab === 'deployment' && session.user && session.user.role === 'ADMIN') {
                    loadDeploymentFiles();
                }
            }, [activeTab, session.state]);

            // Download PDF Forensic Report
            const handleGeneratePDF = (analysis) => {
                if (!analysis) return;
                
                try {
                    const { jsPDF } = window.jspdf;
                    const doc = new jsPDF();

                    // Header Banner
                    doc.setFillColor(15, 23, 42); // dark slate
                    doc.rect(0, 0, 210, 35, 'F');
                    
                    doc.setTextColor(20, 184, 166); // Cyber teal
                    doc.setFontSize(22);
                    doc.setFont('helvetica', 'bold');
                    doc.text("PhishShield Security Report", 14, 20);

                    doc.setTextColor(148, 163, 184);
                    doc.setFontSize(10);
                    doc.text(`ID: ${analysis.id}  |  Generated: ${new Date(analysis.timestamp).toLocaleString()}`, 14, 28);

                    // Risk Score Badge
                    let scoreColor = [34, 197, 94]; // Safe green
                    if (analysis.scoring.score >= 75) scoreColor = [239, 68, 68]; // Red
                    else if (analysis.scoring.score >= 50) scoreColor = [249, 115, 22]; // Orange
                    else if (analysis.scoring.score >= 25) scoreColor = [234, 179, 8]; // Yellow

                    doc.setFillColor(...scoreColor);
                    doc.roundedRect(14, 42, 182, 18, 3, 3, 'F');
                    doc.setTextColor(255, 255, 255);
                    doc.setFontSize(12);
                    doc.setFont('helvetica', 'bold');
                    doc.text(`OVERALL RISK RATING: ${analysis.scoring.riskCategory} (${analysis.scoring.score} / 100)`, 20, 54);

                    // Section 1: Email Header Summary
                    doc.setTextColor(30, 41, 59);
                    doc.setFontSize(14);
                    doc.text("1. Email Envelope & Header Overview", 14, 72);
                    doc.setLineWidth(0.5);
                    doc.setDrawColor(226, 232, 240);
                    doc.line(14, 75, 196, 75);

                    doc.setFontSize(10);
                    doc.setFont('helvetica', 'normal');
                    doc.text(`From: ${analysis.headers.from}`, 14, 83);
                    doc.text(`To: ${analysis.headers.to}`, 14, 90);
                    doc.text(`Subject: ${analysis.headers.subject}`, 14, 97);
                    doc.text(`Date: ${analysis.headers.date}`, 14, 104);
                    doc.text(`Return-Path: ${(analysis.headers.returnPath && (analysis.headers.returnPath.text || analysis.headers.returnPath.value)) || analysis.headers.returnPath || 'None'}`, 14, 111);
                    doc.text(`Reply-To: ${analysis.headers.replyTo}`, 14, 118);

                    // Section 2: Authentication
                    doc.setFontSize(14);
                    doc.setFont('helvetica', 'bold');
                    doc.text("2. Sender Authentication Checks", 14, 132);
                    doc.line(14, 135, 196, 135);

                    doc.setFontSize(10);
                    doc.setFont('helvetica', 'normal');
                    doc.text(`SPF Result: ${analysis.auth.spfStatus}`, 14, 143);
                    doc.text(`DKIM Result: ${analysis.auth.dkimStatus}`, 14, 150);
                    doc.text(`DMARC Result: ${analysis.auth.dmarcStatus}`, 14, 157);

                    // Section 3: Risk Factors
                    doc.setFontSize(14);
                    doc.setFont('helvetica', 'bold');
                    doc.text("3. Key Identified Risk Factors", 14, 172);
                    doc.line(14, 175, 196, 175);

                    let yPos = 183;
                    if (analysis.scoring.factors.length === 0) {
                        doc.setFontSize(10);
                        doc.setFont('helvetica', 'italic');
                        doc.text("No suspicious indicators or high-risk threat vectors detected.", 14, yPos);
                    } else {
                        analysis.scoring.factors.forEach((f, idx) => {
                            if (yPos > 260) {
                                doc.addPage();
                                yPos = 20;
                            }
                            doc.setFontSize(10);
                            doc.setFont('helvetica', 'bold');
                            doc.text(`• [${f.points > 0 ? '+' + f.points : f.points} pts] ${f.title}`, 14, yPos);
                            doc.setFont('helvetica', 'normal');
                            const splitDesc = doc.splitTextToSize(f.desc, 170);
                            doc.text(splitDesc, 20, yPos + 6);
                            yPos += 10 + (splitDesc.length * 5);
                        });
                    }

                    // Page 2: URLs & Attachments
                    doc.addPage();
                    doc.setFontSize(14);
                    doc.setFont('helvetica', 'bold');
                    doc.text("4. Extracted URLs & Reputation", 14, 20);
                    doc.line(14, 23, 196, 23);

                    yPos = 32;
                    if (analysis.urls.length === 0) {
                        doc.setFontSize(10);
                        doc.setFont('helvetica', 'italic');
                        doc.text("No hyperlinks detected in email body.", 14, yPos);
                        yPos += 10;
                    } else {
                        analysis.urls.forEach((u) => {
                            if (yPos > 260) { doc.addPage(); yPos = 20; }
                            doc.setFontSize(9);
                            doc.setFont('helvetica', u.riskFlag ? 'bold' : 'normal');
                            doc.setTextColor(u.riskFlag ? 220 : 50, 38, 38);
                            doc.text(`URL: ${u.url.substring(0, 75)}...`, 14, yPos);
                            doc.setTextColor(100, 116, 139);
                            doc.text(`Domain: ${u.domain} | Typosquat: ${u.isTyposquat ? 'YES' : 'NO'} | Direct IP: ${u.isIP ? 'YES' : 'NO'}`, 14, yPos + 5);
                            yPos += 12;
                        });
                    }

                    doc.setTextColor(30, 41, 59);
                    doc.setFontSize(14);
                    doc.setFont('helvetica', 'bold');
                    doc.text("5. Cryptographic Attachment Hashes", 14, yPos + 10);
                    doc.line(14, yPos + 13, 196, yPos + 13);
                    yPos += 22;

                    if (analysis.attachments.length === 0) {
                        doc.setFontSize(10);
                        doc.setFont('helvetica', 'italic');
                        doc.text("No file attachments detected.", 14, yPos);
                    } else {
                        analysis.attachments.forEach((att) => {
                            if (yPos > 250) { doc.addPage(); yPos = 20; }
                            doc.setFontSize(10);
                            doc.setFont('helvetica', 'bold');
                            doc.text(`File: ${att.name} (${att.size})`, 14, yPos);
                            doc.setFontSize(8);
                            doc.setFont('helvetica', 'normal');
                            doc.text(`SHA-256: ${att.sha256}`, 14, yPos + 6);
                            doc.text(`MD5: ${att.md5}`, 14, yPos + 11);
                            yPos += 18;
                        });
                    }

                    // Footer Disclaimer
                    doc.setFontSize(8);
                    doc.setTextColor(148, 163, 184);
                    doc.text("DISCLAIMER: PhishShield automated analysis is an advisory security tool. Verify findings before taking operational action.", 14, 285);

                    doc.save(`PhishShield_Report_${analysis.id}.pdf`);
                    showToast(`PDF Forensic Report PhishShield_Report_${analysis.id}.pdf downloaded!`, 'success');
                } catch (err) {
                    console.error('PDF Generation Error:', err);
                    showToast('Failed to generate PDF. Make sure popups/scripts are enabled.', 'error');
                }
            };


            // Stats Aggregations for Executive Dashboard
            const totalScans = investigations.length;
            const criticalScans = investigations.filter(i => i.scoring.score >= 75).length;
            const highRiskScans = investigations.filter(i => i.scoring.score >= 50 && i.scoring.score < 75).length;
            const safeScans = investigations.filter(i => i.scoring.score < 25).length;
            const totalUrlsAnalyzed = investigations.reduce((acc, i) => acc + ((i.urls && i.urls.length) || 0), 0);

            /*
             * The dashboard is only available to a signed in account. Before,
             * everybody saw the console as a fictional administrator and the
             * screens showed invented data (F-03).
             */
            if (session.state === 'loading') {
                return (
                    <div className="min-h-screen flex items-center justify-center bg-gray-950 text-gray-100">
                        <div className="text-center">
                            <i className="fas fa-circle-notch fa-spin text-teal-400 text-3xl"></i>
                            <p className="mt-4 text-xs text-gray-400">Checking your session...</p>
                        </div>
                    </div>
                );
            }

            if (session.state !== 'authenticated') {
                return (
                    <LoginScreen
                        darkMode={darkMode}
                        loginForm={loginForm}
                        setLoginForm={setLoginForm}
                        loginError={loginError}
                        loginBusy={loginBusy}
                        onSubmit={event => {
                            event.preventDefault();
                            signIn('/api/auth/login', loginForm);
                        }}
                        onGoogle={credential => signIn('/api/auth/google', { credential }, { 'X-PhishShield-Login': 'google' })}
                    />
                );
            }

            return (
                <div className={`min-h-screen flex flex-col ${darkMode ? 'bg-gray-950 text-gray-100' : 'bg-gray-50 text-gray-900'}`}>
                    
                    {/* Toast Notification Container */}
                    {toast && (
                        <div className={`fixed top-5 right-5 z-50 flex items-center gap-3 px-4 py-3 rounded-xl shadow-2xl border transition-all transform animate-bounce ${
                            toast.type === 'error' ? 'bg-rose-950/90 text-rose-200 border-rose-800' :
                            toast.type === 'warning' ? 'bg-amber-950/90 text-amber-200 border-amber-800' :
                            'bg-emerald-950/90 text-emerald-200 border-emerald-800'
                        }`}>
                            <i className={`fas ${toast.type === 'error' ? 'fa-circle-exclamation' : toast.type === 'warning' ? 'fa-triangle-exclamation' : 'fa-circle-check'} text-lg`}></i>
                            <span className="text-sm font-medium">{toast.message}</span>
                        </div>
                    )}

                    {}
                    {/* Main Navigation Header */}
                    <header className={`sticky top-0 z-40 border-b ${darkMode ? 'bg-gray-900/80 border-gray-800' : 'bg-white/80 border-gray-200'} backdrop-blur-md`}>
                        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
                            
                            {/* Brand Logo */}
                            <div className="flex items-center gap-3 cursor-pointer" onClick={() => setActiveTab('dashboard')}>
                                <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-teal-500 to-cyan-500 flex items-center justify-center shadow-lg shadow-teal-500/20">
                                    <i className="fas fa-shield-halved text-gray-950 text-xl font-bold"></i>
                                </div>
                                <div>
                                    <span className="text-xl font-extrabold tracking-tight bg-gradient-to-r from-teal-400 to-cyan-400 bg-clip-text text-transparent">PhishShield</span>
                                    <span className="hidden sm:inline-block ml-2 text-xs px-2 py-0.5 rounded-full bg-teal-500/10 text-teal-400 font-mono border border-teal-500/20">v{"__PHISHSHIELD_VERSION__"} SecOps</span>
                                </div>
                            </div>

                            {/* Nav Tabs */}
                            <nav className="hidden md:flex items-center gap-1 min-w-0 overflow-x-auto">
                                {[
                                    { id: 'dashboard', label: 'Dashboard', icon: 'fa-chart-pie' },
                                    { id: 'analyzer', label: 'Email Analyzer', icon: 'fa-magnifying-glass' },
                                    { id: 'history', label: 'Investigations', icon: 'fa-box-archive' },
                                    { id: 'intel', label: 'Threat Intel', icon: 'fa-globe' },
                                    { id: 'admin', label: 'Admin Center', icon: 'fa-user-gear', adminOnly: true },
                                    { id: 'deployment', label: 'Source & Deploy', icon: 'fa-code-branch' }
                                ].filter((tab) => !tab.adminOnly || user.role === 'ADMIN').map((tab) => (
                                    <button
                                        key={tab.id}
                                        onClick={() => setActiveTab(tab.id)}
                                        title={tab.label}
                                        aria-label={tab.label}
                                        aria-current={activeTab === tab.id ? 'page' : undefined}
                                        className={`flex items-center gap-2 px-2 xl:px-3 py-2 rounded-lg text-sm font-medium transition-all whitespace-nowrap ${
                                            activeTab === tab.id
                                                ? 'bg-teal-500/15 text-teal-400 border border-teal-500/30'
                                                : darkMode ? 'text-gray-400 hover:text-gray-200 hover:bg-gray-800/50' : 'text-gray-600 hover:text-gray-900 hover:bg-gray-100'
                                        }`}
                                    >
                                        <i className={`fas ${tab.icon} text-xs`}></i>
                                        <span className="hidden xl:inline">{tab.label}</span>
                                    </button>
                                ))}
                            </nav>

                            {/* User & Mode Controls */}
                            <div className="flex items-center gap-3">
                                <button
                                    onClick={() => setDarkMode(!darkMode)}
                                    className={`p-2.5 rounded-xl border transition-all ${
                                        darkMode ? 'bg-gray-800 border-gray-700 text-amber-400 hover:bg-gray-700' : 'bg-gray-100 border-gray-300 text-slate-700 hover:bg-gray-200'
                                    }`}
                                    title="Toggle Light/Dark Theme"
                                >
                                    <i className={`fas ${darkMode ? 'fa-sun' : 'fa-moon'}`}></i>
                                </button>

                                <div className="hidden lg:flex items-center gap-2 pl-3 border-l border-gray-700/50">
                                    <div className="w-8 h-8 rounded-full bg-teal-500/20 border border-teal-500/40 flex items-center justify-center text-teal-400 font-bold text-xs">
                                        {user.role === 'ADMIN' ? 'ADM' : 'ANA'}
                                    </div>
                                    <div className="text-left text-xs">
                                        <div className="font-semibold">{user.name}</div>
                                        <div className="text-gray-400 text-[10px]">{user.email}</div>
                                    </div>
                                </div>

                                <button
                                    onClick={handleLogout}
                                    className="px-3 py-2 rounded-xl bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-300 text-xs font-semibold transition-all whitespace-nowrap"
                                    title="Sign out"
                                    aria-label="Sign out"
                                >
                                    <i className="fas fa-right-from-bracket sm:mr-2"></i><span className="hidden sm:inline">Sign out</span>
                                </button>
                            </div>
                        </div>
                    </header>

                    {/* Mobile Navigation Dropdown */}
                    <div className="md:hidden flex overflow-x-auto gap-2 p-2 bg-gray-900/90 border-b border-gray-800 text-xs">
                        {[
                            { id: 'dashboard', label: 'Dashboard', icon: 'fa-chart-pie' },
                            { id: 'analyzer', label: 'Analyzer', icon: 'fa-magnifying-glass' },
                            { id: 'history', label: 'History', icon: 'fa-box-archive' },
                            { id: 'intel', label: 'Intel', icon: 'fa-globe' },
                            { id: 'admin', label: 'Admin', icon: 'fa-user-gear', adminOnly: true },
                            { id: 'deployment', label: 'Code & Docs', icon: 'fa-code-branch' }
                        ].filter((tab) => !tab.adminOnly || user.role === 'ADMIN').map(tab => (
                            <button
                                key={tab.id}
                                onClick={() => setActiveTab(tab.id)}
                                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md whitespace-nowrap ${
                                    activeTab === tab.id ? 'bg-teal-500 text-gray-950 font-bold' : 'text-gray-400 hover:bg-gray-800'
                                }`}
                            >
                                <i className={`fas ${tab.icon}`}></i>
                                {tab.label}
                            </button>
                        ))}
                    </div>

                    {/* Main Workspace Body */}
                    <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
                        
                        {}
                        {/* TAB 1: EXECUTIVE DASHBOARD */}
                        {activeTab === 'dashboard' && (
                            <div className="space-y-8 animate-fadeIn">
                                
                                {/* Gmail Integration Card */}
                                <div className={`rounded-2xl border p-5 sm:p-6 ${darkMode ? 'bg-gray-900/70 border-gray-800' : 'bg-white border-gray-200'} shadow-xl`}>
                                    <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
                                        <div>
                                            <div className="flex items-center gap-2 mb-2">
                                                <div className="w-9 h-9 rounded-lg bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400">
                                                    <i className="fab fa-google"></i>
                                                </div>
                                                <div>
                                                    <h2 className="font-bold text-base">Gmail Integration</h2>
                                                    <p className="text-xs text-gray-400">Analyze suspicious emails directly from Gmail</p>
                                                </div>
                                            </div>
                                            <div className="flex items-center gap-2 text-xs mt-3">
                                                <span className={`w-2 h-2 rounded-full ${gmailStatus.activeCount > 0 ? 'bg-emerald-400' : 'bg-gray-500'}`}></span>
                                                <span className={gmailStatus.activeCount > 0 ? 'text-emerald-400' : 'text-gray-400'}>
                                                    {gmailStatus.loading
                                                        ? 'Checking connections...'
                                                        : gmailStatus.error ? gmailStatus.error
                                                        : gmailStatus.activeCount > 0
                                                            ? gmailStatus.activeCount + ' active connection token(s)'
                                                            : 'No active connection token'}
                                                </span>
                                            </div>
                                        </div>

                                        <div className="flex flex-wrap gap-2">
                                            {gmailStatus.error ? (
                                                <button onClick={loadGmailConnections} className="text-teal-400 font-bold">
                                                    Retry status check
                                                </button>
                                            ) : gmailStatus.loading ? null : gmailStatus.activeCount === 0 ? (
                                                <button
                                                    onClick={connectGmail}
                                                    disabled={gmailConnecting}
                                                    className="px-4 py-2.5 rounded-xl bg-teal-500 text-gray-950 font-bold text-sm hover:bg-teal-400 disabled:opacity-50 disabled:cursor-not-allowed transition-all"
                                                >
                                                    <i className={`fas ${gmailConnecting ? 'fa-spinner fa-spin' : 'fa-link'} mr-2`}></i>
                                                    {gmailConnecting ? 'Generating...' : 'Connect Gmail'}
                                                </button>
                                            ) : (
                                                <button
                                                    onClick={revokeGmail}
                                                    disabled={gmailConnecting}
                                                    className="px-4 py-2.5 rounded-xl bg-red-500/10 text-red-400 border border-red-500/30 font-semibold text-sm hover:bg-red-500/20 disabled:opacity-50 transition-all"
                                                >
                                                    <i className="fas fa-unlink mr-2"></i>
                                                    Disconnect
                                                </button>
                                            )}
                                        </div>
                                    </div>

                                    {gmailStatus.token && (
                                        <div className="mt-5 p-4 rounded-xl bg-gray-950/60 border border-amber-500/20">
                                            <div className="flex items-start gap-3">
                                                <i className="fas fa-key text-amber-400 mt-1"></i>
                                                <div className="min-w-0 flex-1">
                                                    <h3 className="text-sm font-bold text-amber-300">One-time Gmail connection token</h3>
                                                    <p className="text-xs text-gray-400 mt-1 mb-3">
                                                        Copy this token now and paste it into the PhishShield Gmail add-on. For security, this token is shown only when it is generated.
                                                    </p>
                                                    <div className="flex flex-col sm:flex-row gap-2">
                                                        <input
                                                            readOnly
                                                            value={gmailStatus.token}
                                                            className="flex-1 min-w-0 px-3 py-2 rounded-lg bg-gray-900 border border-gray-700 text-teal-300 font-mono text-xs outline-none"
                                                            onFocus={(e) => e.target.select()}
                                                        />
                                                        <button
                                                            onClick={copyGmailToken}
                                                            className="px-4 py-2 rounded-lg bg-teal-500 text-gray-950 font-bold text-xs hover:bg-teal-400 transition-all"
                                                        >
                                                            <i className="fas fa-copy mr-2"></i>
                                                            Copy Token
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    )}

                                    <div className="mt-4 text-[11px] text-gray-500">
                                        <i className="fas fa-shield-halved mr-1"></i>
                                        The add-on uses a bearer connection token. Disconnecting revokes every token of this account.
                                    </div>
                                </div>
                                {/* Welcome Hero Banner */}
                                <div className="relative overflow-hidden rounded-2xl bg-gradient-to-r from-gray-900 via-teal-950 to-gray-900 border border-teal-500/30 p-6 sm:p-8 shadow-2xl">
                                    <div className="relative z-10 max-w-2xl">
                                        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-teal-500/10 text-teal-400 text-xs font-semibold border border-teal-500/20 mb-3">
                                            <i className="fas fa-microchip"></i> College Minor Project: Phishing Email Analysis & Prevention
                                        </div>
                                        <h1 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
                                            Automated Phishing Forensic & Risk Inspection Engine
                                        </h1>
                                        <p className="mt-2 text-sm sm:text-base text-gray-300">
                                            Upload raw <code className="text-teal-400 code-font">.eml</code> headers, analyze SPF/DKIM/DMARC domain alignment, inspect attachment hashes safely, and generate explainable risk verdicts.
                                        </p>
                                        <div className="mt-6 flex flex-wrap gap-3">
                                            <button
                                                onClick={() => setActiveTab('analyzer')}
                                                className="px-5 py-2.5 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-sm transition-all shadow-lg shadow-teal-500/20 flex items-center gap-2"
                                            >
                                                <i className="fas fa-upload"></i> Analyze New .EML File
                                            </button>
                                            <button
                                                onClick={() => handleAnalyzeText(SAMPLE_EMAILS.phishing_paypal.raw)}
                                                className="px-5 py-2.5 rounded-xl bg-gray-800 hover:bg-gray-700 text-teal-300 font-semibold text-sm border border-teal-500/30 transition-all flex items-center gap-2"
                                            >
                                                <i className="fas fa-vial"></i> Load PayPal Phishing Demo
                                            </button>
                                        </div>
                                    </div>
                                    <div className="absolute right-4 bottom-0 opacity-15 pointer-events-none text-teal-400 text-9xl">
                                        <i className="fas fa-shield-virus"></i>
                                    </div>
                                </div>

                                {/* Metrics Cards Grid */}
                                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                                    <div className={`p-5 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} shadow-sm`}>
                                        <div className="flex items-center justify-between">
                                            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Total Scans</span>
                                            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 text-cyan-400 flex items-center justify-center">
                                                <i className="fas fa-envelope-open-text"></i>
                                            </div>
                                        </div>
                                        <div className="mt-4 text-3xl font-extrabold">{totalScans}</div>
                                        <div className="mt-1 text-xs text-gray-400">Recorded investigations</div>
                                    </div>

                                    <div className={`p-5 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} shadow-sm`}>
                                        <div className="flex items-center justify-between">
                                            <span className="text-xs font-semibold text-rose-400 uppercase tracking-wider">Critical / High Risk</span>
                                            <div className="w-9 h-9 rounded-xl bg-rose-500/10 text-rose-400 flex items-center justify-center">
                                                <i className="fas fa-triangle-exclamation"></i>
                                            </div>
                                        </div>
                                        <div className="mt-4 text-3xl font-extrabold text-rose-500">{criticalScans + highRiskScans}</div>
                                        <div className="mt-1 text-xs text-rose-400/80">{Math.round(((criticalScans + highRiskScans) / (totalScans || 1)) * 100)}% threat ratio</div>
                                    </div>

                                    <div className={`p-5 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} shadow-sm`}>
                                        <div className="flex items-center justify-between">
                                            <span className="text-xs font-semibold text-emerald-400 uppercase tracking-wider">Legitimate / Safe</span>
                                            <div className="w-9 h-9 rounded-xl bg-emerald-500/10 text-emerald-400 flex items-center justify-center">
                                                <i className="fas fa-circle-check"></i>
                                            </div>
                                        </div>
                                        <div className="mt-4 text-3xl font-extrabold text-emerald-400">{safeScans}</div>
                                        <div className="mt-1 text-xs text-emerald-400/80">Verified emails</div>
                                    </div>

                                    <div className={`p-5 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} shadow-sm`}>
                                        <div className="flex items-center justify-between">
                                            <span className="text-xs font-semibold text-amber-400 uppercase tracking-wider">Extracted URLs</span>
                                            <div className="w-9 h-9 rounded-xl bg-amber-500/10 text-amber-400 flex items-center justify-center">
                                                <i className="fas fa-link"></i>
                                            </div>
                                        </div>
                                        <div className="mt-4 text-3xl font-extrabold text-amber-400">{totalUrlsAnalyzed}</div>
                                        <div className="mt-1 text-xs text-gray-400">Domains cross-checked</div>
                                    </div>
                                </div>

                                {/* Recent Investigations Table & Preset Quick Load */}
                                <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
                                    
                                    {/* Recent Scans Table */}
                                    <div className={`lg:col-span-2 p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                        <div className="flex items-center justify-between mb-6">
                                            <h2 className="text-lg font-bold flex items-center gap-2">
                                                <i className="fas fa-clock-rotate-left text-teal-400"></i> Recent Email Forensic Investigations
                                            </h2>
                                            <button onClick={() => setActiveTab('history')} className="text-xs text-teal-400 hover:underline font-semibold">View All ({investigations.length})</button>
                                        </div>

                                        <div className="overflow-x-auto">
                                            <table className="w-full text-left text-xs">
                                                <thead>
                                                    <tr className={`border-b ${darkMode ? 'border-gray-800 text-gray-400' : 'border-gray-200 text-gray-500'} uppercase font-semibold`}>
                                                        <th className="py-3 px-2">ID</th>
                                                        <th className="py-3 px-2">Subject / Sender</th>
                                                        <th className="py-3 px-2">Risk Score</th>
                                                        <th className="py-3 px-2 text-right">Action</th>
                                                    </tr>
                                                </thead>
                                                <tbody className="divide-y divide-gray-800/40">
                                                    {investigations.slice(0, 5).map((inv) => (
                                                        <tr key={shortId(inv.id)} className="hover:bg-gray-800/30 transition-colors">
                                                            <td className="py-3.5 px-2 font-mono text-gray-400">{shortId(inv.id)}</td>
                                                            <td className="py-3.5 px-2 max-w-xs truncate">
                                                                <div className="font-semibold text-gray-200 truncate">{inv.headers.subject}</div>
                                                                <div className="text-gray-400 text-[11px] truncate">{inv.headers.from}</div>
                                                            </td>
                                                            <td className="py-3.5 px-2">
                                                                <span className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-bold ${
                                                                    inv.scoring.score >= 75 ? 'bg-rose-500/10 text-rose-400 border border-rose-500/30' :
                                                                    inv.scoring.score >= 50 ? 'bg-orange-500/10 text-orange-400 border border-orange-500/30' :
                                                                    inv.scoring.score >= 25 ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30' :
                                                                    'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30'
                                                                }`}>
                                                                    {inv.scoring.score} / 100 ({inv.scoring.riskCategory})
                                                                </span>
                                                            </td>
                                                            <td className="py-3.5 px-2 text-right">
                                                                <button
                                                                    onClick={() => { setCurrentAnalysis(inv); setActiveTab('analyzer'); }}
                                                                    className="px-3 py-1 rounded-lg bg-teal-500/10 hover:bg-teal-500/20 text-teal-400 border border-teal-500/30 font-medium text-xs transition-all"
                                                                >
                                                                    Inspect
                                                                </button>
                                                            </td>
                                                        </tr>
                                                    ))}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>

                                    {/* Quick Demonstration Samples */}
                                    <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} flex flex-col justify-between`}>
                                        <div>
                                            <h2 className="text-lg font-bold flex items-center gap-2 mb-2">
                                                <i className="fas fa-flask text-teal-400"></i> Sample Evaluation Test Cases
                                            </h2>
                                            <p className="text-xs text-gray-400 mb-4">
                                                Select pre-configured email datasets to test detection mechanisms instantly without local .eml files.
                                            </p>

                                            <div className="space-y-3">
                                                {Object.entries(SAMPLE_EMAILS).map(([key, sample]) => (
                                                    <button
                                                        key={key}
                                                        onClick={() => handleAnalyzeText(sample.raw)}
                                                        className={`w-full text-left p-3.5 rounded-xl border transition-all flex items-center justify-between group ${
                                                            darkMode ? 'bg-gray-800/40 border-gray-700/60 hover:bg-gray-800 hover:border-teal-500/40' : 'bg-gray-50 border-gray-200 hover:bg-teal-50'
                                                        }`}
                                                    >
                                                        <div className="pr-2">
                                                            <div className="text-xs font-bold text-gray-200 group-hover:text-teal-400">{sample.name}</div>
                                                            <div className="text-[11px] text-gray-400 code-font">{sample.filename}</div>
                                                        </div>
                                                        <i className="fas fa-chevron-right text-xs text-gray-500 group-hover:text-teal-400 group-hover:translate-x-1 transition-all"></i>
                                                    </button>
                                                ))}
                                            </div>
                                        </div>

                                        <div className="mt-6 p-3 rounded-xl bg-teal-500/10 border border-teal-500/20 text-xs text-teal-300 flex items-start gap-2.5">
                                            <i className="fas fa-circle-info text-teal-400 mt-0.5"></i>
                                            <span>
                                                All analysis is executed safely in isolation. No attachments are executed and sensitive data is not submitted to public vendors without permission.
                                            </span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        )}

                        {}
                        {/* TAB 2: EMAIL FORENSIC ANALYZER */}
                        {activeTab === 'analyzer' && (
                            <div className="space-y-8 animate-fadeIn">
                                
                                {/* Upload Dropzone & Direct Paste */}
                                <div className={`p-6 sm:p-8 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} transition-all`}>
                                    <div className="max-w-3xl mx-auto text-center">
                                        <h2 className="text-xl font-bold mb-2">Upload Suspicious .EML File</h2>
                                        <p className="text-xs text-gray-400 mb-6">
                                            Drag and drop your raw RFC 822 email file or paste raw header content below for instant risk scoring.
                                        </p>

                                        {/* Dropzone area */}
                                        <div
                                            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
                                            onDragLeave={() => setDragActive(false)}
                                            onDrop={handleDrop}
                                            className={`p-8 rounded-2xl border-2 border-dashed transition-all cursor-pointer flex flex-col items-center justify-center ${
                                                dragActive ? 'border-teal-400 bg-teal-500/10' : darkMode ? 'border-gray-700 bg-gray-900/40 hover:border-gray-600' : 'border-gray-300 bg-gray-50 hover:bg-gray-100'
                                            }`}
                                        >
                                            <input
                                                type="file"
                                                accept=".eml,.txt,message/rfc822"
                                                className="hidden"
                                                id="emlFileInput"
                                                onChange={(e) => {
                                                    if (e.target.files[0]) {
                                                        handleAnalyzeFile(e.target.files[0]);
                                                    }
                                                }}
                                            />
                                            <label htmlFor="emlFileInput" className="cursor-pointer flex flex-col items-center">
                                                <div className="w-14 h-14 rounded-2xl bg-teal-500/10 text-teal-400 flex items-center justify-center text-2xl mb-3 border border-teal-500/20">
                                                    <i className="fas fa-cloud-arrow-up"></i>
                                                </div>
                                                <span className="text-sm font-bold text-gray-200">Click to browse or drop .eml file here</span>
                                                <span className="text-xs text-gray-400 mt-1">Supports standard Outlook/Thunderbird/Gmail raw format</span>
                                            </label>
                                        </div>

                                        {/* Paste Raw Accordion */}
                                        <details className="mt-4 text-left">
                                            <summary className="text-xs font-semibold text-teal-400 cursor-pointer hover:underline">
                                                Or paste raw email headers / source code text manually
                                            </summary>
                                            <div className="mt-3 space-y-2">
                                                <textarea
                                                    rows="5"
                                                    value={pastedContent}
                                                    onChange={(e) => setPastedContent(e.target.value)}
                                                    placeholder="Paste raw 'From:', 'To:', 'Authentication-Results:' and MIME body here..."
                                                    className={`w-full p-3 rounded-xl border text-xs code-font ${
                                                        darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-gray-50 border-gray-300 text-gray-900'
                                                    }`}
                                                ></textarea>
                                                <button
                                                    onClick={() => handleAnalyzeText(pastedContent)}
                                                    className="px-4 py-2 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-xs transition-all shadow-md"
                                                >
                                                    Analyze Raw Text
                                                </button>
                                            </div>
                                        </details>
                                    </div>
                                </div>

                                {/* Loading state skeleton */}
                                {isAnalyzing && (
                                    <div className="p-12 text-center rounded-2xl bg-gray-900/80 border border-teal-500/30">
                                        <div className="inline-block animate-spin text-teal-400 text-4xl mb-4">
                                            <i className="fas fa-circle-notch"></i>
                                        </div>
                                        <div className="text-lg font-bold text-gray-200">Parsing Email MIME & Header Alignment...</div>
                                        <p className="text-xs text-gray-400 mt-1">Extracting SPF/DKIM flags, calculating cryptographic attachment SHA-256 hashes, evaluating typosquatting URLs...</p>
                                    </div>
                                )}

                                {}
                                {/* Active Analysis Results */}
                                {!isAnalyzing && currentAnalysis && (
                                    <div className="space-y-6">
                                        
                                        {/* Analysis Header Bar & Score Verdict */}
                                        <div className={`p-6 sm:p-8 rounded-2xl border ${darkMode ? 'bg-gray-900/80 border-gray-800' : 'bg-white border-gray-200'} shadow-xl flex flex-col lg:flex-row items-start lg:items-center justify-between gap-6`}>
                                            <div>
                                                <div className="flex items-center gap-3">
                                                    <span className="font-mono text-xs text-teal-400 bg-teal-500/10 px-2.5 py-1 rounded-md border border-teal-500/20">{currentAnalysis.id}</span>
                                                    <span className="text-xs text-gray-400">{new Date(currentAnalysis.timestamp).toLocaleString()}</span>
                                                </div>
                                                <h1 className="text-xl sm:text-2xl font-extrabold text-white mt-2">{currentAnalysis.headers.subject}</h1>
                                                <p className="text-xs text-gray-400 mt-1">Sender: <span className="text-gray-200 font-mono">{currentAnalysis.headers.from}</span></p>
                                            </div>

                                            {/* Score Badge Card */}
                                            <div className="flex items-center gap-4 w-full lg:w-auto justify-between lg:justify-end border-t lg:border-t-0 pt-4 lg:pt-0 border-gray-800">
                                                <div className="text-right">
                                                    <div className="text-xs text-gray-400 uppercase font-semibold">Automated Risk Score</div>
                                                    <div className={`text-3xl font-extrabold ${
                                                        currentAnalysis.scoring.score >= 75 ? 'text-rose-500' :
                                                        currentAnalysis.scoring.score >= 50 ? 'text-orange-500' :
                                                        currentAnalysis.scoring.score >= 25 ? 'text-amber-400' : 'text-emerald-400'
                                                    }`}>
                                                        {currentAnalysis.scoring.score} <span className="text-sm font-normal text-gray-400">/ 100</span>
                                                    </div>
                                                    <span className={`inline-block text-[11px] font-bold px-2.5 py-0.5 rounded-full mt-1 ${
                                                        currentAnalysis.scoring.score >= 75 ? 'bg-rose-500/20 text-rose-300' :
                                                        currentAnalysis.scoring.score >= 50 ? 'bg-orange-500/20 text-orange-300' :
                                                        currentAnalysis.scoring.score >= 25 ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300'
                                                    }`}>
                                                        {currentAnalysis.scoring.riskCategory}
                                                    </span>
                                                </div>

                                                <button
                                                    onClick={() => handleGeneratePDF(currentAnalysis)}
                                                    className="px-4 py-3 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-xs transition-all shadow-lg shadow-teal-500/20 flex items-center gap-2"
                                                >
                                                    <i className="fas fa-file-pdf text-sm"></i> PDF Report
                                                </button>
                                            </div>
                                        </div>

                                        {/* Breakdown Cards Grid */}
                                        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                                            
                                            {/* Explainable Risk Factors Column */}
                                            <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                                <h3 className="text-base font-bold mb-4 flex items-center gap-2">
                                                    <i className="fas fa-list-check text-teal-400"></i> Score Factors Breakdown
                                                </h3>

                                                {currentAnalysis.scoring.factors.length === 0 ? (
                                                    <div className="p-4 rounded-xl bg-emerald-500/10 text-emerald-400 text-xs border border-emerald-500/20 flex items-center gap-2">
                                                        <i className="fas fa-shield-check text-base"></i>
                                                        <span>No phishing indicators detected. Header alignment & link reputation appear clean.</span>
                                                    </div>
                                                ) : (
                                                    <div className="space-y-3">
                                                        {currentAnalysis.scoring.factors.map((factor, idx) => (
                                                            <div key={idx} className="p-3.5 rounded-xl bg-gray-800/50 border border-gray-700/60 text-xs space-y-1">
                                                                <div className="flex items-center justify-between font-bold">
                                                                    <span className="text-rose-400">{factor.title}</span>
                                                                    <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono">+{factor.points}</span>
                                                                </div>
                                                                <p className="text-gray-300 text-[11px] leading-relaxed">{factor.desc}</p>
                                                            </div>
                                                        ))}
                                                    </div>
                                                )}
                                            </div>

                                            {/* SPF / DKIM / DMARC Authentication Card */}
                                            <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                                <h3 className="text-base font-bold mb-4 flex items-center gap-2">
                                                    <i className="fas fa-key text-teal-400"></i> Domain Email Authentication
                                                </h3>

                                                <div className="space-y-3">
                                                    {[
                                                        { title: 'SPF (Sender Policy Framework)', status: currentAnalysis.auth.spfStatus, desc: 'Validates if sending server IP is allowed by domain.' },
                                                        { title: 'DKIM (DomainKeys Identified Mail)', status: currentAnalysis.auth.dkimStatus, desc: 'Cryptographically verifies message integrity during transit.' },
                                                        { title: 'DMARC Alignment', status: currentAnalysis.auth.dmarcStatus, desc: 'Ensures From address aligns with SPF and DKIM domains.' }
                                                    ].map((item, idx) => (
                                                        <div key={idx} className="p-3.5 rounded-xl bg-gray-800/50 border border-gray-700/60 text-xs flex items-center justify-between">
                                                            <div>
                                                                <div className="font-bold text-gray-200">{item.title}</div>
                                                                <div className="text-[11px] text-gray-400 mt-0.5">{item.desc}</div>
                                                            </div>
                                                            <span className={`px-2.5 py-1 rounded-md font-mono font-bold text-[11px] ${
                                                                item.status === 'PASS' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' :
                                                                item.status === 'FAIL' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' :
                                                                'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                                                            }`}>
                                                                {item.status}
                                                            </span>
                                                        </div>
                                                    ))}
                                                </div>

                                                <div className="mt-4 pt-4 border-t border-gray-800 text-xs space-y-2">
                                                    <div className="flex justify-between text-gray-400">
                                                        <span>From Domain:</span>
                                                        <span className="font-mono text-gray-200">{currentAnalysis.auth.fromDomain || 'None'}</span>
                                                    </div>
                                                    <div className="flex justify-between text-gray-400">
                                                        <span>Return-Path Domain:</span>
                                                        <span className="font-mono text-gray-200">{currentAnalysis.auth.returnPathDomain || 'None'}</span>
                                                    </div>
                                                </div>
                                            </div>

                                            {/* Extracted URLs & Typosquat Analysis */}
                                            <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                                <h3 className="text-base font-bold mb-4 flex items-center gap-2">
                                                    <i className="fas fa-link text-teal-400"></i> Extracted URLs ({currentAnalysis.urls.length})
                                                </h3>

                                                {currentAnalysis.urls.length === 0 ? (
                                                    <p className="text-xs text-gray-400 italic">No external hyperlinks found in email body.</p>
                                                ) : (
                                                    <div className="space-y-3 max-h-72 overflow-y-auto pr-1">
                                                        {currentAnalysis.urls.map((u, idx) => (
                                                            <div key={idx} className={`p-3 rounded-xl border text-xs space-y-1 ${
                                                                u.riskFlag ? 'bg-rose-950/20 border-rose-800/60' : 'bg-gray-800/40 border-gray-700/50'
                                                            }`}>
                                                                <div className="font-mono text-[11px] text-teal-300 break-all">{u.url}</div>
                                                                <div className="flex items-center justify-between text-[10px] text-gray-400">
                                                                    <span>Host: <strong className="text-gray-200">{u.domain}</strong></span>
                                                                    {u.riskFlag && <span className="text-rose-400 font-bold">⚠️ Suspicious Domain</span>}
                                                                </div>
                                                            </div>
                                                        ))}
                                                    </div>
                                                )}
                                            </div>
                                        </div>

                                        {/* Cryptographic Attachment Hashes Table */}
                                        <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                            <h3 className="text-base font-bold mb-2 flex items-center gap-2">
                                                <i className="fas fa-file-shield text-teal-400"></i> Cryptographic Attachment Hashes ({currentAnalysis.attachments.length})
                                            </h3>
                                            <p className="text-xs text-gray-400 mb-4">
                                                Calculating SHA-256 / MD5 hashes allows checking threat reputation against databases (e.g., VirusTotal) without executing dangerous code in local environments.
                                            </p>

                                            {currentAnalysis.attachments.length === 0 ? (
                                                <p className="text-xs text-gray-400 italic">No file attachments included in this email.</p>
                                            ) : (
                                                <div className="overflow-x-auto">
                                                    <table className="w-full text-left text-xs">
                                                        <thead>
                                                            <tr className="border-b border-gray-800 text-gray-400 uppercase">
                                                                <th className="py-2.5 px-3">Filename</th>
                                                                <th className="py-2.5 px-3">Size</th>
                                                                <th className="py-2.5 px-3">SHA-256 Hash</th>
                                                                <th className="py-2.5 px-3">Type Risk</th>
                                                            </tr>
                                                        </thead>
                                                        <tbody className="divide-y divide-gray-800/40 font-mono">
                                                            {currentAnalysis.attachments.map((att, idx) => (
                                                                <tr key={idx} className="hover:bg-gray-800/30">
                                                                    <td className="py-3 px-3 font-semibold text-gray-200">{att.name}</td>
                                                                    <td className="py-3 px-3 text-gray-400">{att.size}</td>
                                                                    <td className="py-3 px-3 text-teal-400 text-[11px] truncate max-w-xs">{att.sha256}</td>
                                                                    <td className="py-3 px-3">
                                                                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                                                            att.isExecutable ? 'bg-rose-500/20 text-rose-400' : 'bg-emerald-500/20 text-emerald-400'
                                                                        }`}>
                                                                            {att.isExecutable ? 'EXECUTABLE / HIGH RISK' : 'CLEAN TYPE'}
                                                                        </span>
                                                                    </td>
                                                                </tr>
                                                            ))}
                                                        </tbody>
                                                    </table>
                                                </div>
                                            )}
                                        </div>

                                        {/* Sanitized HTML / Body Preview */}
                                        <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                            <h3 className="text-base font-bold mb-3 flex items-center gap-2">
                                                <i className="fas fa-eye text-teal-400"></i> Sanitized Message Content
                                            </h3>
                                            <div className="p-4 rounded-xl bg-gray-950 border border-gray-800 text-xs text-gray-300 max-h-60 overflow-y-auto font-mono whitespace-pre-wrap">
                                                {((currentAnalysis.content && (currentAnalysis.content.cleanText || currentAnalysis.content.raw)) || 'No readable body content was found in this message.')}
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}

                        {}
                        {/* TAB 3: INVESTIGATION HISTORY */}
                        {activeTab === 'history' && (
                            <div className="space-y-6 animate-fadeIn">
                                <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                                    <div>
                                        <h2 className="text-xl font-bold">Investigation Records & Logs</h2>
                                        <p className="text-xs text-gray-400">
                                            Every investigation that was analyzed with this account, stored in the database.
                                        </p>
                                    </div>

                                    {/* Search & Filter Inputs */}
                                    <div className="flex flex-wrap items-center gap-3 w-full sm:w-auto">
                                        <input
                                            type="text"
                                            placeholder="Search by ID, Subject, From..."
                                            value={historySearch}
                                            onChange={(e) => setHistorySearch(e.target.value)}
                                            className={`px-3.5 py-2 rounded-xl border text-xs ${
                                                darkMode ? 'bg-gray-900 border-gray-800 text-gray-200' : 'bg-white border-gray-300'
                                            }`}
                                        />
                                        <select
                                            value={historyFilter}
                                            onChange={(e) => setHistoryFilter(e.target.value)}
                                            className={`px-3.5 py-2 rounded-xl border text-xs ${
                                                darkMode ? 'bg-gray-900 border-gray-800 text-gray-200' : 'bg-white border-gray-300'
                                            }`}
                                        >
                                            <option value="ALL">All Risk Levels</option>
                                            <option value="CRITICAL">Critical Only</option>
                                            <option value="HIGH RISK">High Risk</option>
                                            <option value="SUSPICIOUS">Suspicious</option>
                                            <option value="SAFE">Safe Only</option>
                                        </select>
                                        <button
                                            onClick={loadInvestigations}
                                            disabled={historyLoading}
                                            className="px-3.5 py-2 rounded-xl bg-teal-500/10 text-teal-400 border border-teal-500/30 text-xs font-semibold hover:bg-teal-500/20 disabled:opacity-50"
                                        >
                                            {historyLoading ? 'Loading...' : 'Refresh'}
                                        </button>
                                    </div>
                                </div>

                                {/* History Table */}
                                <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} overflow-x-auto`}>
                                    {investigations.length === 0 && !historyLoading ? (
                                        <div className="py-10 text-center">
                                            <i className="fas fa-inbox text-3xl text-gray-600 mb-3"></i>
                                            <p className="text-sm text-gray-400">No investigations recorded for this account yet.</p>
                                            <button
                                                onClick={() => setActiveTab('analyzer')}
                                                className="mt-4 px-4 py-2 rounded-xl bg-teal-500 text-gray-950 font-bold text-xs"
                                            >
                                                Analyze an email
                                            </button>
                                        </div>
                                    ) : (
                                        <table className="w-full text-left text-xs">
                                            <thead>
                                                <tr className="border-b border-gray-800 text-gray-400 uppercase font-semibold">
                                                    <th className="py-3 px-3">Investigation ID</th>
                                                    <th className="py-3 px-3">Date</th>
                                                    <th className="py-3 px-3">Subject</th>
                                                    <th className="py-3 px-3">Sender Domain</th>
                                                    <th className="py-3 px-3">Risk Rating</th>
                                                    <th className="py-3 px-3 text-right">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody className="divide-y divide-gray-800/40">
                                                {investigations
                                                    .filter(inv => {
                                                        const haystack = [
                                                            inv.id,
                                                            inv.headers && inv.headers.subject,
                                                            inv.headers && inv.headers.from
                                                        ].filter(Boolean).join(' ').toLowerCase();
                                                        const matchQuery = haystack.includes(historySearch.toLowerCase());
                                                        const matchFilter = historyFilter === 'ALL' ||
                                                            (inv.scoring && inv.scoring.riskCategory === historyFilter);
                                                        return matchQuery && matchFilter;
                                                    })
                                                    .map(inv => (
                                                        <tr key={shortId(inv.id)} className="hover:bg-gray-800/30 transition-colors">
                                                            <td className="py-3.5 px-3 font-mono text-teal-400 font-semibold" title={shortId(inv.id)}>
                                                                {shortId(inv.id)}
                                                            </td>
                                                            <td className="py-3.5 px-3 text-gray-400">
                                                                {new Date(inv.timestamp || inv.createdAt).toLocaleDateString()}
                                                            </td>
                                                            <td className="py-3.5 px-3 font-medium text-gray-200 max-w-xs truncate">
                                                                {inv.headers && inv.headers.subject}
                                                            </td>
                                                            <td className="py-3.5 px-3 code-font text-gray-300">
                                                                {(inv.auth && inv.auth.fromDomain) || 'N/A'}
                                                            </td>
                                                            <td className="py-3.5 px-3">
                                                                <span className={`px-2.5 py-1 rounded-full text-[10px] font-bold ${
                                                                    inv.scoring.score >= 75 ? 'bg-rose-500/20 text-rose-400' :
                                                                    inv.scoring.score >= 50 ? 'bg-orange-500/20 text-orange-400' :
                                                                    inv.scoring.score >= 25 ? 'bg-amber-500/20 text-amber-400' : 'bg-emerald-500/20 text-emerald-400'
                                                                }`}>
                                                                    {inv.scoring.score} ({inv.scoring.riskCategory})
                                                                </span>
                                                            </td>
                                                            <td className="py-3.5 px-3 text-right space-x-2">
                                                                <button
                                                                    onClick={() => { setCurrentAnalysis(inv); setActiveTab('analyzer'); }}
                                                                    className="px-2.5 py-1 rounded bg-teal-500/10 hover:bg-teal-500/20 text-teal-400 font-medium"
                                                                >
                                                                    Inspect
                                                                </button>
                                                                <button
                                                                    onClick={() => handleGeneratePDF(inv)}
                                                                    className="px-2.5 py-1 rounded bg-gray-800 hover:bg-gray-700 text-gray-300"
                                                                >
                                                                    PDF
                                                                </button>
                                                                <button
                                                                    onClick={() => deleteInvestigation(inv.id)}
                                                                    title="Delete this investigation"
                                                                    className="px-2 py-1 rounded bg-rose-500/10 text-rose-400 hover:bg-rose-500/20"
                                                                >
                                                                    <i className="fas fa-trash"></i>
                                                                </button>
                                                            </td>
                                                        </tr>
                                                    ))}
                                            </tbody>
                                        </table>
                                    )}
                                </div>
                            </div>
                        )}
                        {/* TAB 4: THREAT INTEL API LOOKUP */}
                        {activeTab === 'intel' && (
                            <div className="space-y-6 animate-fadeIn max-w-4xl mx-auto">
                                <div className={`p-6 sm:p-8 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                    <h2 className="text-xl font-bold mb-2">VirusTotal & URLScan Threat Intelligence</h2>
                                    <p className="text-xs text-gray-400 mb-6">
                                        Cross-reference domain names, hostnames, and URLs against community threat intelligence feeds.
                                        The API keys are configured on the server and never reach the browser.
                                    </p>

                                    {/* Search Input */}
                                    <div className="flex gap-3 mb-6">
                                        <input
                                            type="text"
                                            placeholder="Enter domain or URL (e.g., paypa1-verify-account.com)..."
                                            value={intelQuery}
                                            onChange={(e) => setIntelQuery(e.target.value)}
                                            onKeyDown={(e) => { if (e.key === 'Enter') handleRunIntelLookup(); }}
                                            className={`flex-1 px-4 py-2.5 rounded-xl border text-xs code-font ${
                                                darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-gray-50 border-gray-300'
                                            }`}
                                        />
                                        <button
                                            onClick={() => handleRunIntelLookup()}
                                            disabled={isIntelLoading}
                                            className="px-5 py-2.5 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-xs transition-all flex items-center gap-2 disabled:opacity-60 disabled:cursor-not-allowed"
                                        >
                                            {isIntelLoading ? <i className="fas fa-spinner animate-spin"></i> : <i className="fas fa-magnifying-glass"></i>}
                                            Lookup Threat
                                        </button>
                                    </div>

                                    <div className="p-4 rounded-xl bg-gray-800/40 border border-gray-700/60 text-xs flex items-start gap-2.5">
                                        <i className="fas fa-circle-info text-teal-400 mt-0.5"></i>
                                        <span className="text-gray-300">
                                            A source that is not configured on the server answers with
                                            <code className="text-teal-400 code-font mx-1">NOT_CONFIGURED</code>
                                            and no verdict. Set <code className="text-teal-400 code-font">VIRUSTOTAL_API_KEY</code> and
                                            <code className="text-teal-400 code-font">URLSCAN_API_KEY</code> in the environment to enable them.
                                        </span>
                                    </div>
                                </div>

                                {/* Results Box */}
                                {intelResult && (
                                    <div className={`p-6 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'} space-y-6 animate-fadeIn`}>
                                        <div className="flex items-center justify-between border-b border-gray-800 pb-4">
                                            <div>
                                                <span className="text-xs text-gray-400">Threat Query:</span>
                                                <h3 className="text-lg font-bold font-mono text-teal-400">{intelResult.query}</h3>
                                            </div>
                                            <span className="text-xs text-gray-400">{intelResult.timestamp}</span>
                                        </div>

                                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-6">
                                            {/* VT Panel */}
                                            <div className="p-4 rounded-xl bg-gray-800/40 border border-gray-700/60 space-y-3">
                                                <div className="font-bold flex items-center justify-between">
                                                    <span className="text-sm">VirusTotal Engine Verdict</span>
                                                    <span className="text-[10px] px-2 py-0.5 rounded bg-teal-500/20 text-teal-300">{intelResult.virustotal.status}</span>
                                                </div>
                                                {intelResult.virustotal.status === 'LIVE_API_SUCCESS' ? (
                                                    <>
                                                        <div className="text-2xl font-extrabold text-rose-400">
                                                            {intelResult.virustotal.malicious} / {intelResult.virustotal.malicious + intelResult.virustotal.harmless} <span className="text-xs text-gray-400">Flagged Malicious</span>
                                                        </div>
                                                        <div className="text-[11px] text-gray-400">
                                                            Suspicious: {intelResult.virustotal.suspicious} &middot; Undetected: {intelResult.virustotal.undetected} &middot; Reputation: {intelResult.virustotal.reputation === null ? 'n/a' : intelResult.virustotal.reputation}
                                                        </div>
                                                        <div className="flex flex-wrap gap-1.5">
                                                            {intelResult.virustotal.tags.map((t, i) => (
                                                                <span key={i} className="px-2 py-0.5 rounded bg-gray-900 text-[10px] font-mono text-gray-300">#{t}</span>
                                                            ))}
                                                        </div>
                                                    </>
                                                ) : (
                                                    <div className="text-xs text-gray-400">
                                                        No live VirusTotal verdict was returned for this domain.
                                                    </div>
                                                )}
                                            </div>

                                            {/* URLScan Panel */}
                                            <div className="p-4 rounded-xl bg-gray-800/40 border border-gray-700/60 space-y-3">
                                                <div className="font-bold flex items-center justify-between">
                                                    <span className="text-sm">URLScan.io Threat Score</span>
                                                    <span className="text-[10px] px-2 py-0.5 rounded bg-teal-500/20 text-teal-300">{intelResult.urlscan.status}</span>
                                                </div>
                                                {intelResult.urlscan.status === 'LIVE_API_SUCCESS' ? (
                                                    <>
                                                        <div className={`text-2xl font-extrabold ${intelResult.urlscan.score > 50 ? 'text-rose-400' : 'text-emerald-400'}`}>
                                                            {intelResult.urlscan.verdict} ({intelResult.urlscan.score}/100)
                                                        </div>
                                                        <div className="text-xs text-gray-400">
                                                            Primary IP: <span className="font-mono text-gray-200">{intelResult.urlscan.primaryIP}</span>
                                                            {intelResult.urlscan.country !== 'n/a' && <> &middot; Country: <span className="font-mono text-gray-200">{intelResult.urlscan.country}</span></>}
                                                        </div>
                                                    </>
                                                ) : (
                                                    <div className="text-xs text-gray-400">
                                                        No live URLScan result was returned for this domain.
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    </div>
                                )}
                            </div>
                        )}
                        {/* TAB 5: ADMIN & SECURITY CENTER */}
                        {activeTab === 'admin' && user.role === 'ADMIN' && (
                            <div className="space-y-6 animate-fadeIn max-w-5xl mx-auto">
                                <div className={`p-6 sm:p-8 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                    <div className="flex items-center justify-between mb-6">
                                        <div>
                                            <h2 className="text-xl font-bold">Admin & Account Management</h2>
                                            <p className="text-xs text-gray-400">Manage the accounts of this PhishShield installation.</p>
                                        </div>
                                        <span className="px-3 py-1 rounded-full bg-teal-500/10 text-teal-400 text-xs font-mono border border-teal-500/20">ROLE: {user.role}</span>
                                    </div>

                                    {adminError && (
                                        <div className="mb-4 p-3 rounded-xl bg-rose-950/60 border border-rose-500/30 text-xs text-rose-300">
                                            <i className="fas fa-circle-exclamation mr-2"></i>{adminError}
                                        </div>
                                    )}

                                    {/* Create account */}
                                    <form onSubmit={createUser} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 mb-6">
                                        <input
                                            type="text"
                                            required
                                            placeholder="Full name"
                                            value={newUser.name}
                                            onChange={(e) => setNewUser({ ...newUser, name: e.target.value })}
                                            className={`px-3 py-2 rounded-xl border text-xs ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-white border-gray-300'}`}
                                        />
                                        <input
                                            type="email"
                                            required
                                            placeholder="Email address"
                                            value={newUser.email}
                                            onChange={(e) => setNewUser({ ...newUser, email: e.target.value })}
                                            className={`px-3 py-2 rounded-xl border text-xs ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-white border-gray-300'}`}
                                        />
                                        <input
                                            type="password"
                                            required
                                            minLength={10}
                                            placeholder="Password (10+ characters)"
                                            value={newUser.password}
                                            onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
                                            className={`px-3 py-2 rounded-xl border text-xs ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-white border-gray-300'}`}
                                        />
                                        <select
                                            value={newUser.role}
                                            onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
                                            className={`px-3 py-2 rounded-xl border text-xs ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-white border-gray-300'}`}
                                        >
                                            <option value="ANALYST">Analyst</option>
                                            <option value="ADMIN">Administrator</option>
                                        </select>
                                        <button
                                            type="submit"
                                            className="px-3 py-2 rounded-xl bg-teal-500 hover:bg-teal-400 text-gray-950 font-bold text-xs"
                                        >
                                            <i className="fas fa-user-plus mr-2"></i>Create account
                                        </button>
                                    </form>

                                    {/* Account table */}
                                    <div className="overflow-x-auto">
                                        <table className="w-full text-left text-xs">
                                            <thead>
                                                <tr className="border-b border-gray-800 text-gray-400 uppercase font-semibold">
                                                    <th className="py-3 px-3">Name</th>
                                                    <th className="py-3 px-3">Email</th>
                                                    <th className="py-3 px-3">Role</th>
                                                    <th className="py-3 px-3">Status</th>
                                                    <th className="py-3 px-3">Last sign in</th>
                                                    <th className="py-3 px-3 text-right">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody className="divide-y divide-gray-800/40">
                                                {adminLoading && (
                                                    <tr><td colSpan="6" className="py-6 text-center text-gray-400">Loading accounts...</td></tr>
                                                )}
                                                {!adminLoading && adminUsers.map(u => (
                                                    <tr key={u.id} className="hover:bg-gray-800/30 transition-colors">
                                                        <td className="py-3.5 px-3 font-medium text-gray-200">{u.name}</td>
                                                        <td className="py-3.5 px-3 font-mono text-gray-300">{u.email}</td>
                                                        <td className="py-3.5 px-3">
                                                            <select
                                                                value={u.role}
                                                                onChange={(e) => updateUser(u.id, { role: e.target.value })}
                                                                className={`px-2 py-1 rounded-lg border text-[11px] ${darkMode ? 'bg-gray-950 border-gray-800 text-gray-200' : 'bg-white border-gray-300'}`}
                                                            >
                                                                <option value="ANALYST">ANALYST</option>
                                                                <option value="ADMIN">ADMIN</option>
                                                            </select>
                                                        </td>
                                                        <td className="py-3.5 px-3">
                                                            <span className={`px-2.5 py-1 rounded-full text-[10px] font-bold ${
                                                                u.is_active ? 'bg-emerald-500/20 text-emerald-400' : 'bg-rose-500/20 text-rose-400'
                                                            }`}>
                                                                {u.is_active ? 'ACTIVE' : 'DEACTIVATED'}
                                                            </span>
                                                        </td>
                                                        <td className="py-3.5 px-3 text-gray-400">
                                                            {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'never'}
                                                        </td>
                                                        <td className="py-3.5 px-3 text-right">
                                                            <button
                                                                onClick={() => updateUser(u.id, { is_active: !u.is_active })}
                                                                className={`px-2.5 py-1 rounded font-medium ${
                                                                    u.is_active
                                                                        ? 'bg-rose-500/10 text-rose-400 hover:bg-rose-500/20'
                                                                        : 'bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20'
                                                                }`}
                                                            >
                                                                {u.is_active ? 'Deactivate' : 'Reactivate'}
                                                            </button>
                                                        </td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>

                                    <div className="mt-5 p-3 rounded-xl bg-teal-500/10 border border-teal-500/20 text-xs text-teal-300 flex items-start gap-2.5">
                                        <i className="fas fa-circle-info text-teal-400 mt-0.5"></i>
                                        <span>
                                            Deactivating an account revokes its sessions and its Gmail connection tokens immediately.
                                            The account can no longer sign in.
                                        </span>
                                    </div>
                                </div>
                            </div>
                        )}
                        {/* TAB 6: DEPLOYMENT & SOURCE CODE SPECIFICATIONS */}
                        {activeTab === 'deployment' && (
                            <div className="space-y-6 animate-fadeIn">
                                <div className={`p-6 sm:p-8 rounded-2xl border ${darkMode ? 'bg-gray-900/60 border-gray-800' : 'bg-white border-gray-200'}`}>
                                    <h2 className="text-xl font-bold mb-2">Production Architecture & Deployment Suite</h2>
                                    <p className="text-xs text-gray-400 mb-6">
                                        The files below are read from the running service, so they are the ones that
                                        actually build and run this deployment.
                                    </p>

                                    {!user || user.role !== 'ADMIN' ? (
                                        <div className="p-4 rounded-xl bg-gray-800/40 border border-gray-700/60 text-xs text-gray-400">
                                            <i className="fas fa-lock text-teal-400 mr-2"></i>
                                            The deployment files are visible to administrators only.
                                        </div>
                                    ) : (
                                    <div className="space-y-6 text-xs">

                                        {/* The real repository files */}
                                        {deploymentFiles.loading && (
                                            <div className="py-6 text-center text-gray-400">Reading the deployment files...</div>
                                        )}
                                        {!deploymentFiles.loading && deploymentFiles.error && (
                                            <div className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/30 text-xs text-rose-300">
                                                <i className="fas fa-circle-exclamation mr-2"></i>{deploymentFiles.error}
                                            </div>
                                        )}
                                        {!deploymentFiles.loading && !deploymentFiles.error && deploymentFiles.files.map(file => (
                                            <div key={file.name}>
                                                <div className="font-bold text-teal-400 mb-1 flex items-center gap-2">
                                                    <i className="fas fa-file-code"></i> {file.name}
                                                </div>
                                                <pre className="p-4 rounded-xl bg-gray-950 border border-gray-800 text-teal-300 font-mono overflow-x-auto whitespace-pre-wrap">
{file.content || 'The file is not present in this deployment.'}
                                                </pre>
                                            </div>
                                        ))}

                                        {/* API surface */}
                                        <div>
                                            <div className="font-bold text-teal-400 mb-1 flex items-center gap-2">
                                                <i className="fab fa-node-js"></i> HTTP API
                                            </div>
                                            <pre className="p-4 rounded-xl bg-gray-950 border border-gray-800 text-teal-300 font-mono overflow-x-auto">
{`POST   /api/auth/login                sign in, returns a session cookie
POST   /api/auth/logout               end the session and revoke the token
GET    /api/auth/me                    the signed in account
GET    /api/investigations             the investigations of this account
DELETE /api/investigations/:id         delete one investigation
POST   /api/v1/analyze-text            analyze a raw RFC 822 email
POST   /api/v1/analyze-eml             analyze an uploaded .eml file
GET    /api/admin/users                list the accounts (administrator)
POST   /api/admin/users                create an account (administrator)
PATCH  /api/admin/users/:id            activate, deactivate or re-role
GET    /api/admin/deployment-files     the real deployment files (administrator)
GET    /api/intel/domain?domain=...    VirusTotal and URLScan lookup
POST   /api/integrations/gmail/connect     create a Gmail connection token
GET    /api/integrations/gmail/connections list the Gmail connections
POST   /api/integrations/gmail/revoke      revoke all Gmail tokens
GET    /api/integrations/gmail/status      check a token (bearer, add-on)
POST   /api/integrations/gmail/disconnect  revoke one token (bearer, add-on)
GET    /health                         health and database state`}
                                            </pre>
                                        </div>

                                    </div>
                                    )}
                                </div>
                            </div>
                        )}
                    </main>

                    {}
                    {/* App Footer */}
                    <footer className={`border-t py-6 text-center text-xs ${darkMode ? 'bg-gray-900/40 border-gray-800 text-gray-500' : 'bg-gray-100 border-gray-200 text-gray-600'}`}>
                        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-3">
                            <div className="flex items-center gap-2">
                                <i className="fas fa-shield-halved text-teal-400"></i>
                                <span className="font-semibold text-gray-300">PhishShield Cybersecurity Project</span>
                            </div>
                            <div>College Minor Project: Phishing Email Analysis and Prevention</div>
                            <div>© 2026 PhishShield. For educational & SOC research purposes.</div>
                        </div>
                    </footer>
                </div>
            );
        }

        // Render React Application Root
        const root = ReactDOM.createRoot(document.getElementById('root'));
        root.render(<App />);
    