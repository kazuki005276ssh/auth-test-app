'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';

interface UserInfo {
  nameId: string;
  email:  string;
  name:   string;
}

export default function DashboardPage() {
  const router = useRouter();
  const [user, setUser]       = useState<UserInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [loggingOut, setLoggingOut] = useState(false);

  useEffect(() => {
    fetch('/api/me', { credentials: 'include', cache: 'no-store' })
      .then(r => {
        if (!r.ok || !r.headers.get('content-type')?.includes('application/json')) {
          router.replace('/');
          return null;
        }
        return r.json();
      })
      .then(data => {
        if (data) setUser(data);
      })
      .catch(() => router.replace('/'))
      .finally(() => setLoading(false));
  }, [router]);

  // Poll session validity every 30s to detect IdP-initiated SLO from other apps
  useEffect(() => {
    if (!user) return;
    const interval = setInterval(() => {
      fetch('/api/me', { credentials: 'include', cache: 'no-store' })
        .then(r => {
          if (!r.ok || !r.headers.get('content-type')?.includes('application/json')) {
            router.replace('/');
          }
        })
        .catch(() => router.replace('/'));
    }, 30000);
    return () => clearInterval(interval);
  }, [user, router]);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      const res = await fetch('/auth/logout', {
        method: 'POST',
        credentials: 'include',
      });
      if (!res.ok) throw new Error('logout failed');
      const data = await res.json();
      // Navigate to Okta SLO URL (SP-initiated SAML SLO)
      window.location.href = data.logoutUrl;
    } catch {
      setLoggingOut(false);
      alert('ログアウトに失敗しました。');
    }
  };

  if (loading) return null;
  if (!user)   return null;

  return (
    <div className="card">
      <span className="badge">SAML 2.0 SP — 認証済み</span>
      <h1>Dashboard</h1>
      <p className="subtitle">SAMLアサーションから取得したユーザー情報</p>

      <div className="info-grid">
        <div className="info-row">
          <div className="info-label">NameID</div>
          <div className="info-value">{user.nameId || '—'}</div>
        </div>
        <div className="info-row">
          <div className="info-label">Email</div>
          <div className="info-value">{user.email || '—'}</div>
        </div>
        <div className="info-row">
          <div className="info-label">Name</div>
          <div className="info-value">{user.name || '—'}</div>
        </div>
      </div>

      <button className="btn btn-danger" onClick={handleLogout} disabled={loggingOut}>
        {loggingOut ? 'ログアウト中...' : 'ログアウト'}
      </button>

      <div className="slo-note">
        <h3>SAML SLO フロー (SP-initiated)</h3>
        <ol>
          <li>SP が署名付き SAMLLogoutRequest を Okta へ送信</li>
          <li>Okta がセッションを終了し、接続アプリへ SLO を伝播</li>
          <li>OIDC テストアプリへ Front-Channel Logout が発行される</li>
          <li>Okta が SAMLLogoutResponse を返し、SP のセッションが完全終了</li>
        </ol>
      </div>
    </div>
  );
}
