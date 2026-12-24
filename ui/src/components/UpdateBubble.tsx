import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Download, Loader2, X } from 'lucide-react';
import { useZhubStore } from '../store';
import { api } from '../api';
import type { AppState, AppUpdateMethod, UpdateStatus } from '../types';
import { Button } from './ui';

export function localUpdateMethod(state: AppState): AppUpdateMethod {
  if (state.platform !== 'windows' && state.platform !== 'linux') return 'manual';
  const method = state.capabilities.app_update_method;
  if (method === 'native' || method === 'package_manager' || method === 'missing_pkexec') return method;
  // Old Linux hosts cannot attest to GUI installation ownership.
  return method == null && state.platform === 'windows' ? 'native' : 'manual';
}

export function installableTag(state: AppState | null | undefined) {
  if (!state || localUpdateMethod(state) !== 'native') return null;
  const updates = state.updates;
  return updates.zhub_update_available && updates.zhub_latest &&
    updates.zhub_latest === updates.zhub_installable_tag ? updates.zhub_latest : null;
}

export function officialReleasePage(updates: UpdateStatus) {
  const root = 'https://github.com/othoryel/zhub';
  const tag = updates.zhub_latest;
  return updates.zhub_release_url !== root + '/tags' && tag && /^v[0-9]+\.[0-9]+(?:\.[0-9]+)?$/.test(tag)
    ? root + '/releases/tag/' + tag : root + '/tags';
}

function needsMetadataCheck(message: string) {
  return ['Release changed.', 'Release package unavailable', 'Missing GitHub SHA-256',
    'No newer stable release', 'Invalid release tag', 'Unsupported platform'].some(reason => message.includes(reason));
}

export const showUpdate = () => window.dispatchEvent(new Event('zhub:show-update'));

export function UpdateBubble() {
  const tag = useZhubStore(s=>installableTag(s.state));
  // A→B→A is a new transaction, even though its tag string is the same.
  return tag ? <ReleaseBubble key={tag} tag={tag}/> : null;
}

function ReleaseBubble({tag}: {tag: string}) {
  const win = useZhubStore(s=>s.state?.platform === 'windows');
  const ru = useZhubStore(s=>s.lang === 'ru');
  const [hidden, hide] = useState(false);
  const [retry, again] = useState(0);
  const [phase, setPhase] = useState<'loading'|'ready'|'installing'|'done'|'error'>('loading');
  const [error, setError] = useState('');
  const [checking, setChecking] = useState(false);
  const epoch = useRef(0);
  useEffect(()=>{
    const show = () => hide(false);
    window.addEventListener('zhub:show-update',show);
    return ()=>window.removeEventListener('zhub:show-update',show);
  },[]);
  useEffect(()=>{
    const generation = ++epoch.current;
    hide(false);
    setPhase('loading');
    setError('');
    if (!isTauri()) { setPhase('ready'); }
    else {
      invoke('prepare_app_update',{tag}).then(()=>{
        if (epoch.current === generation) setPhase('ready');
      }).catch(e=>{
        if (epoch.current === generation) { setError(String(e)); setPhase('error'); }
      });
    }
    return ()=>{ ++epoch.current; };
  },[tag,retry]);
  if (hidden) return null;
  const tr = (r:string,e:string)=>ru?r:e;
  const install = async () => {
    if (phase!=='ready' || !isTauri()) return;
    const generation = epoch.current;
    setPhase('installing');
    try {
      await invoke('install_app_update',{tag});
      if (epoch.current === generation) setPhase('done');
    } catch (e) {
      if (epoch.current === generation) {setError(String(e));setPhase('error');}
    }
  };
  const stale = phase === 'error' && needsMetadataCheck(error);
  const checkManifest = async () => {
    if (checking) return;
    const generation = epoch.current;
    setChecking(true);
    try {
      const fresh = await api.checkUpdates();
      if (epoch.current !== generation) return;
      useZhubStore.getState().applyState(fresh);
      // A new tag starts its own effect. Only retry this tag after fresh metadata
      // actually confirms it; never submit the same stale request on its own.
      if (installableTag(fresh) === tag) again(x => x + 1);
    } catch (e) {
      if (epoch.current === generation) setError('Release changed. ' + String(e));
    } finally { if (epoch.current === generation) setChecking(false); }
  };
  const busy = phase==='loading'||phase==='installing';
  return <aside role="status" aria-live="polite" className="fixed bottom-5 right-5 z-[90] w-[350px] max-w-[calc(100vw-40px)] p-4 rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] shadow-2xl text-[var(--text-primary)]">
    <div className="flex items-center gap-2 text-sm font-semibold">
      {busy?<Loader2 size={17} className="animate-spin text-[var(--accent)]"/>:<Download size={17} className="text-[var(--accent)]"/>}
      ZHub {tag}
      <button className="ml-auto p-1" aria-label={tr('Скрыть обновление','Dismiss update')} onClick={()=>hide(true)}><X size={15}/></button>
    </div>
    <p className="text-[13px] my-2 text-[var(--text-secondary)]">
      {phase==='loading'?tr('Загружаем обновление и проверяем файл…','Downloading and verifying the update…'):
       phase==='error'?tr('Обновить ZHub не удалось.','Update failed.'):
       phase==='installing'?tr('Ожидаем подтверждения системы…','Waiting for system approval…'):
       phase==='done'? win?tr('Установщик запущен.','Setup started.'):tr('Готово. ZHub перезапускается.','Installed. Restarting ZHub.'):
       win?tr('Обновление готово. Установщик закроет ZHub. Если у вас Portable, установится отдельная копия.','Ready. Setup will close ZHub. Portable users get a separate installation.'):
       tr('Обновление готово. Потребуется подтверждение администратора. Приложение и служба перезапустятся.','Ready. Administrator approval is required. ZHub and its service will restart.')}
    </p>
    {error && <div className="mb-2 text-xs break-words text-[var(--status-err)]">{error}</div>}
    {(phase==='ready'||phase==='error') && <div className="flex gap-2">
      <Button variant="primary" size="sm" disabled={checking || (phase==='ready' && !isTauri())} onClick={()=>stale?void checkManifest():phase==='error'?again(x=>x+1):void install()}>
        {stale?tr('Проверить версию','Check for updates'):phase==='error'?tr('Повторить','Retry'):tr('Установить','Install')}
      </Button>
      <Button variant="secondary" size="sm" onClick={()=>hide(true)}>{tr('Позже','Later')}</Button>
    </div>}
  </aside>;
}
