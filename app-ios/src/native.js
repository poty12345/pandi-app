// Puente entre Velone y las funciones nativas del iPhone
import { Haptics, ImpactStyle } from '@capacitor/haptics';
import { LocalNotifications } from '@capacitor/local-notifications';
import { Share } from '@capacitor/share';
import { StatusBar, Style } from '@capacitor/status-bar';
import { SplashScreen } from '@capacitor/splash-screen';
import { Camera, CameraResultType, CameraSource } from '@capacitor/camera';
import { Preferences } from '@capacitor/preferences';
import { CapacitorHttp } from '@capacitor/core';

const K = 'nido.sesion';
let notifAsked = false, nid = 1;
async function askNotifications() {
  if (notifAsked) return; notifAsked = true;
  try { const p = await LocalNotifications.checkPermissions(); if (p.display === 'prompt' || p.display === 'prompt-with-rationale') await LocalNotifications.requestPermissions(); } catch (e) {}
}
window.nv = {
  native: true,
  // Sesión guardada en el propio iPhone
  saveSecret: async v => { await Preferences.set({ key: K, value: v }); return true; },
  loadSecret: async () => (await Preferences.get({ key: K })).value,
  clearSecret: async () => { await Preferences.remove({ key: K }); },
  // Vibración al enviar, silenciar o entrar/salir de una llamada
  haptic: kind => { Haptics.impact({ style: kind === 'medium' ? ImpactStyle.Medium : ImpactStyle.Light }).catch(() => {}); askNotifications(); },
  // Hoja de compartir del iPhone (WhatsApp, Mensajes, AirDrop…)
  share: o => Share.share(o).catch(() => {}),
  // Avisos de mensajes nuevos cuando Velone está en segundo plano
  notify: ({ title, body, extra }) => LocalNotifications.schedule({ notifications: [{ id: (nid++ % 2000000000) + 1, title, body, extra }] }).catch(() => {}),
  onNotifyTap: fn => LocalNotifications.addListener('localNotificationActionPerformed', a => fn(a.notification && a.notification.extra)),
  // Buscar canciones en YouTube por su nombre (para /play nombre), con la conexión del propio iPhone
  ytSearchHtml: async q => {
    const r = await CapacitorHttp.get({ url: 'https://www.youtube.com/results?hl=es&gl=ES&sp=EgIQAQ%253D%253D&search_query=' + encodeURIComponent(String(q).slice(0, 150)),
      headers: { 'Accept-Language': 'es-ES,es;q=0.9', Cookie: 'SOCS=CAI; CONSENT=YES+cb', 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36' }, responseType: 'text' });
    return typeof r.data === 'string' ? r.data : '';
  },
  // Selector de fotos nativo (fototeca o cámara) para la foto y el banner
  pickPhoto: async () => {
    try {
      const ph = await Camera.getPhoto({ resultType: CameraResultType.Uri, source: CameraSource.Prompt, quality: 90, width: 1600,
        promptLabelHeader: 'Foto', promptLabelPhoto: 'Elegir de la fototeca', promptLabelPicture: 'Hacer una foto', promptLabelCancel: 'Cancelar' });
      const b = await (await fetch(ph.webPath)).blob();
      return new File([b], 'foto.' + (ph.format || 'jpeg'), { type: b.type || 'image/jpeg' });
    } catch (e) { return null; }
  }
};
StatusBar.setStyle({ style: Style.Dark }).catch(() => {});
addEventListener('DOMContentLoaded', () => setTimeout(() => SplashScreen.hide().catch(() => {}), 300));
