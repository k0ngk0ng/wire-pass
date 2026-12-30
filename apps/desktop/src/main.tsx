import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { installGlobalNoSpellcheck } from './inputPolicy';
import './styles.css';

installGlobalNoSpellcheck();

const mount = document.getElementById('root');
if (mount) {
  createRoot(mount).render(
    <StrictMode>
      <App />
    </StrictMode>
  );
}
