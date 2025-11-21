// Hamburger menu toggle logic
function toggleMenu(e) {
  e.stopPropagation();
  const nav = document.querySelector('.nav');
  nav.classList.toggle('open');
}

function closeMenu() {
  const nav = document.querySelector('.nav');
  if (nav) {
    nav.classList.remove('open');
  }
}

document.addEventListener('DOMContentLoaded', function () {
  const menuBtn = document.getElementById('menu-btn');
  if (menuBtn) {
    menuBtn.addEventListener('click', toggleMenu);
  }
  
  // Close menu when clicking outside
  document.addEventListener('click', function(e) {
    const nav = document.querySelector('.nav');
    const menuBtn = document.getElementById('menu-btn');
    if (nav && nav.classList.contains('open') && !nav.contains(e.target) && e.target !== menuBtn) {
      closeMenu();
    }
  });
});
