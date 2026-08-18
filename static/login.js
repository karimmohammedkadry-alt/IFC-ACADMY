document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('loginForm');
    if (!loginForm) return;

    loginForm.addEventListener('submit', async function(e) {
        e.preventDefault(); // منع إعادة تحميل الصفحة نهائياً

        const usernameInput = document.getElementById('username');
        const passwordInput = document.getElementById('password');
        const errorDiv = document.getElementById('error-msg');
        
        errorDiv.textContent = '';
        const username = usernameInput.value.trim();
        const password = passwordInput.value;

        try {
            const response = await fetch('/login', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': typeof csrfToken !== 'undefined' ? csrfToken : ''
                },
                body: JSON.stringify({ username, password })
            });

            const data = await response.json();

            if (response.ok && data.success) {
                // الانتقال التلقائي لصفحة الداشبورد
                window.location.href = data.redirect || '/dashboard';
            } else {
                errorDiv.textContent = data.message || 'اسم المستخدم أو كلمة المرور غير صحيحة';
            }
        } catch (err) {
            errorDiv.textContent = 'تعذر الاتصال بالخادم، تأكد من تشغيل التطبيق';
        }
    });
});
if (response.ok && data.success) {
    window.location.href = data.redirect || '/dashboard';
}