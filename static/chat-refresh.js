setTimeout(() => {
  if (!document.querySelector("input[name='message']:focus")) window.location.reload();
}, 5000);
