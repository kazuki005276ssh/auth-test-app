'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';

interface UserInfo {
  userId: string;
  email: string;
  name: string;
}

export default function Dashboard() {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [loggingOut, setLoggingOut] = useState(false);
  const router = useRouter();

  useEffect(() => {
    // cache: 'no-store' prevents browser from serving stale cached responses
    // after SLO invalidates the session server-side
    fetch('/api/me', { credentials: 'include', cache: 'no-store' })
      .then(res => {
        // Check both status and Content-Type to detect CloudFront error page
        // (403 from authorizer is converted to 200 + index.html by CloudFront)
        if (!res.ok || !res.headers.get('content-type')?.includes('application/json')) {
          router.push('/');
          return null;
        }
        return res.json();
      })
      .then((data: UserInfo | null) => {
        if (data) setUser(data);
        setLoading(false);
      })
      .catch(() => router.push('/'));
  }, [router]);

  // Poll session validity every 30s to detect SLO from other apps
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

  /**
   * Logout flow:
   * 1. POST /auth/logout → BFF deletes session, clears cookie, returns { logoutUrl }
   * 2. Navigate to logoutUrl (Okta logout endpoint)
   * 3. Okta terminates the Okta session and propagates SLO to connected apps:
   *    - SAML LogoutRequest → saml-test-app
   *    - OIDC Front-Channel Logout → any other OIDC apps
   * 4. Okta redirects back to post_logout_redirect_uri (our home page)
   */
  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      const res = await fetch('/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
      });

      if (!res.ok) {
        throw new Error('Logout request failed');
      }

      const data: { logoutUrl: string } = await res.json();
      // Navigate to Okta logout URL to complete SLO
      window.location.href = data.logoutUrl;
    } catch {
      // On error, clear client state and go home
      router.push('/');
    }
  };

  if (loading) {
    return (
      <div className="container">
        <div className="card">
          <p className="loading">読み込み中...</p>
        </div>
      </div>
    );
  }

  if (!user) return null;

  return (
    <div className="container">
      <div className="card">
        <h1>Dashboard</h1>

        <div className="user-info">
          <h2>ログイン中のユーザー情報</h2>
          <dl>
            <dt>User ID</dt>
            <dd>{user.userId}</dd>
            <dt>メール</dt>
            <dd>{user.email}</dd>
            <dt>名前</dt>
            <dd>{user.name}</dd>
          </dl>
        </div>

        <div className="slo-info">
          <h3>SLO（Single Logout）テスト</h3>
          <p>ログアウトすると以下の順序で実行されます：</p>
          <ul>
            <li>このアプリの DynamoDB セッションを削除</li>
            <li>Okta に id_token_hint 付きでログアウトリクエスト送信</li>
            <li>Okta が全接続アプリへ SLO を伝播</li>
            <li>SAML 連携アプリ → LogoutRequest 送信</li>
            <li>OIDC 連携アプリ → Front-Channel Logout（iframe）</li>
          </ul>
        </div>

        <button
          className="btn btn-danger"
          onClick={handleLogout}
          disabled={loggingOut}
        >
          {loggingOut ? 'ログアウト中...' : 'ログアウト'}
        </button>
      </div>
    </div>
  );
}
