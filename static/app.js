(() => {
  const originalFetch = window.fetch.bind(window);
  window.fetch = (input, init = {}) => {
    const method = (init.method || 'GET').toUpperCase();
    if (['POST','PUT','PATCH','DELETE'].includes(method)) {
      const token = document.querySelector('meta[name="csrf-token"]')?.content;
      if (token) {
        init.headers = new Headers(init.headers || {});
        init.headers.set('X-CSRF-Token', token);
      }
    }
    return originalFetch(input, init).then(response => {
      if (response.status === 401 && location.pathname !== '/login') location.replace('/login');
      return response;
    });
  };

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  }

  async function loadNotifications() {
    const list = document.getElementById('notification-list');
    const count = document.getElementById('notification-count');
    if (!list) return;
    try {
      const response = await fetch('/api/notifications');
      const data = await response.json();
      if (!response.ok || !data.ok) throw new Error();
      if (count) {
        count.textContent = data.count || 0;
        count.style.display = data.count ? 'block' : 'none';
      }
      list.innerHTML = data.items?.length
        ? data.items.map(item => `<div class="ifc-notification-item"><b>${escapeHtml(item.title || 'إشعار')}</b><span>${escapeHtml(item.message || '')}</span></div>`).join('')
        : '<div class="ifc-empty">لا توجد إشعارات جديدة</div>';
    } catch {
      list.innerHTML = '<div class="ifc-empty">تعذر تحميل الإشعارات</div>';
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.body.classList.add('page-enter');
    const wrap = document.getElementById('notification-wrap');
    const button = document.getElementById('notification-btn');
    const close = document.getElementById('notification-close');
    button?.addEventListener('click', e => { e.stopPropagation(); wrap?.classList.toggle('open'); button.setAttribute('aria-expanded', wrap?.classList.contains('open') ? 'true' : 'false'); });
    close?.addEventListener('click', () => wrap?.classList.remove('open'));
    document.addEventListener('click', e => { if (wrap && !wrap.contains(e.target)) wrap.classList.remove('open'); });

    const nav = document.querySelector('.nav-links');
    if (nav && !document.querySelector('.ifc-mobile-toggle')) {
      const toggle = document.createElement('button');
      toggle.className = 'ifc-mobile-toggle';
      toggle.type = 'button';
      toggle.textContent = '☰';
      toggle.setAttribute('aria-label', 'القائمة');
      nav.parentNode.insertBefore(toggle, nav);
      toggle.addEventListener('click', () => nav.classList.toggle('open-mobile'));
    }
    applySiteSettings();
  });

  async function applySiteSettings(){
    try {
      const r=await originalFetch('/api/settings');
      if(!r.ok)return;
      const s=await r.json();
      const enabled=String(s.notifications_enabled ?? 'true')==='true';
      const wrap=document.getElementById('notification-wrap');
      if(wrap && !enabled) wrap.style.display='none'; else if(enabled) loadNotifications();
      if(String(s.theme||'dark')==='light') document.body.classList.add('ifc-light');
      const name=s.academy_name; if(name) document.querySelectorAll('.logo').forEach(x=>x.textContent=name);
      let methods=[]; try{methods=Array.isArray(s.payment_methods)?s.payment_methods:JSON.parse(s.payment_methods||'[]')}catch{}
      if(methods.length){document.querySelectorAll('select').forEach(select=>{const payment=Array.from(select.options).some(o=>o.value==='كاش' || o.value==='انستا باي');if(payment){Array.from(select.options).forEach(o=>{if(o.value && ['كاش','محفظة إلكترونية','انستا باي'].includes(o.value))o.hidden=!methods.includes(o.value)})}})}
    } catch {}
  }
  
})();
