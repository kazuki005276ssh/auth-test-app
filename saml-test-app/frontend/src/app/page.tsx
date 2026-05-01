'use client';

import { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense } from 'react';

function HomeContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [checking, setChecking] = useState(true);
  const error = searchParams.get('error');

  useEffect(() => {
    // If already authenticated, go to dashboard
    fetch('/api/me', { credentials: 'include', cache: 'no-store' })
      .then(r => {
        if (r.ok && r.headers.get('content-type')?.includes('application/json')) {
          router.replace('/dashboard');
        } else {
          setChecking(false);
        }
      })
      .catch(() => setChecking(false));
  }, [router]);

  if (checking) return null;

  return (
    <div className="card">
      <span className="badge">SAML 2.0 SP</span>
      <h1>SAML Test App</h1>
      <p className="subtitle">SAML認証の SSO/SLO（Front-Channel Logout）を検証するアプリ</p>

      {error && (
        <div className="error-msg">
          {error === 'auth_failed'  && 'SAML認証に失敗しました。'}
          {error === 'slo_failed'   && 'シングルログアウト処理に失敗しました。'}
          {error === 'login_failed' && 'ログイン処理の開始に失敗しました。'}
          {!['auth_failed','slo_failed','login_failed'].includes(error) && `エラー: ${error}`}
        </div>
      )}

      <button className="btn btn-primary" onClick={() => { window.location.href = '/auth/login'; }}>
        ログイン
      </button>
    </div>
  );
}

export default function HomePage() {
  return (
    <Suspense>
      <HomeContent />
    </Suspense>
  );
}
