import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'SAML Test App',
  description: 'SAML SP SSO/SLO verification app',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="ja">
      <body>{children}</body>
    </html>
  );
}
