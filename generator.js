(function () {
  const form = document.getElementById('form');
  const targetInput = document.getElementById('target');
  const qrWrap = document.getElementById('qr-wrap');
  const qrContainer = document.getElementById('qr');
  const qrLink = document.getElementById('qr-link');
  const downloadBtn = document.getElementById('download');

  let qrcode = null;

  function baseUrl() {
    // Use current directory as base, replacing current page with index.html
    const url = new URL(location.href);
    url.search = '';
    url.hash = '';
    url.pathname = url.pathname.replace(/[^\/]+$/, 'index.html');
    return url.toString();
  }

  function makeLink(target) {
    const url = new URL(baseUrl());
    if (target && target.trim()) {
      url.searchParams.set('url', target.trim());
    }
    return url.toString();
  }

  function renderQR(link) {
    qrWrap.classList.add('show');
    qrLink.textContent = link;
    qrContainer.innerHTML = '';
    qrcode = new QRCode(qrContainer, {
      text: link,
      width: 220,
      height: 220,
      correctLevel: QRCode.CorrectLevel.M,
      colorDark: '#111827',
      colorLight: '#ffffff'
    });
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const link = makeLink(targetInput.value);
    renderQR(link);
  });

  downloadBtn.addEventListener('click', () => {
    if (!qrcode) return;
    // QRCode.js renders a <img> or <canvas>
    const img = qrContainer.querySelector('img, canvas');
    if (!img) return;

    let dataUrl;
    if (img.tagName === 'IMG') dataUrl = img.src;
    else if (img.tagName === 'CANVAS') dataUrl = img.toDataURL('image/png');

    if (!dataUrl) return;

    const a = document.createElement('a');
    a.href = dataUrl;
    a.download = 'qr-warning.png';
    document.body.appendChild(a);
    a.click();
    a.remove();
  });
})();
