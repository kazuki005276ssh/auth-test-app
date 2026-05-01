'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';

export default function Home() {
  const [checking, setChecking] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const router = useRouter();

  useEffect(() => {
    // Read error from query string (e.g. redirected back from BFF with ?error=...)
    const params = new URLSearchParams(window.location.search);
    const err = params.get('error');
    if (err) {
      setErrorMsg(decodeURIComponent(err));
    }

    // Check if user already has a valid session
    // cache: 'no-store' prevents browser from serving stale cached responses
    // after SLO invalidates the session server-side
    fetch('/api/me', { credentials: 'include', cache: 'no-store' })
      .then(res => {
        if (res.ok && res.headers.get('content-type')?.includes('application/json')) {
          router.push('/dashboard');
        } else {
          setChecking(false);
        }
      })
      .catch(() => setChecking(false));
  }, [router]);

  if (checking && !errorMsg) {
    return (
      <div className="container">
        <div className="card">
          <p className="loading">セッション確認中...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="container">
      <div className="card">
        <h1>OIDC Test App</h1>
        <p>
          OIDC 認証の SSO/SLO（Front-Channel Logout）を検証するアプリ
        </p>

        {errorMsg && (
          <div className="error-banner">
            認証エラー: {errorMsg}
          </div>
        )}

        <button
          className="btn btn-primary"
          onClick={() => { window.location.href = '/auth/login'; }}
        >
          ログイン
        </button>
      </div>
    </div>
  );
}
