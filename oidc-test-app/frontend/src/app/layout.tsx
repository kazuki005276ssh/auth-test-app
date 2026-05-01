import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'OIDC Test App',
  description: 'Okta OIDC SSO/SLO (Front-Channel Logout) 検証アプリ',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="ja">
      <body>{children}</body>
    </html>
  );
}
