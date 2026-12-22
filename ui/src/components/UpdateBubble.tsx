import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Download, Loader2, X } from 'lucide-react';
import { useZhubStore } from '../store';
import { Button } from './ui';

export const showUpdate = () => window.dispatchEvent(new Event('zhub:show-update'));

export function UpdateBubble() {
  const tag = useZhubStore(s=>s.state?.updates.zhub_update_available ? s.state.updates.zhub_latest : null);
  const win = useZhubStore(s=>s.state?.platform === 'windows');
  const ru = useZhubStore(s=>s.lang === 'ru');
  const [hidden, hide] = useState(false);
  const [retry, again] = useState(0);
  const [phase, setPhase] = useState<'loading'|'ready'|'installing'|'done'|'error'>('loading');
  const [error, setError] = useState('');
  const current = useRef(tag);
  current.current = tag;
  useEffect(()=>{
    const show = () => hide(false);
    window.addEventListener('zhub:show-update',show);
    return ()=>window.removeEventListener('zhub:show-update',show);
  },[]);
  useEffect(()=>{
    if (!tag) return;
    let active = true;
    hide(false);
    setPhase('loading');
    setError('');
    if (!isTauri()) { setPhase('ready'); return; }
    invoke('prepare_app_update',{tag}).then(()=>{
      if (active) setPhase('ready');
    }).catch(e=>{
      if (active) { setError(String(e)); setPhase('error'); }
    });
    return ()=>{active=false;};
  },[tag,retry]);
  if (!tag || hidden) return null;
  const tr = (r:string,e:string)=>ru?r:e;
  const install = async () => {
    if (phase!=='ready' || !isTauri()) return;
    setPhase('installing');
    try {
      await invoke('install_app_update',{tag});
      if (current.current===tag) setPhase('done');
    } catch (e) {
      if (current.current===tag) {setError(String(e));setPhase('error');}
    }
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
      <Button variant="primary" size="sm" onClick={()=>phase==='error'?again(x=>x+1):void install()}>
        {phase==='error'?tr('Повторить','Retry'):tr('Установить','Install')}
      </Button>
      <Button variant="secondary" size="sm" onClick={()=>hide(true)}>{tr('Позже','Later')}</Button>
    </div>}
  </aside>;
}
