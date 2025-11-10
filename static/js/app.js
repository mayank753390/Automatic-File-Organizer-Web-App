// Tab navigation
document.querySelectorAll('.nav .nav-item').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav .nav-item').forEach(n=>n.classList.remove('active'));
    btn.classList.add('active');
    const tab = btn.dataset.tab;
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    const el = document.getElementById('tab-' + tab);
    if(el) el.classList.add('active');
  });
});

// FILE ORGANIZER
document.getElementById('organizeBtn')?.addEventListener('click', async () => {
  const folder = document.getElementById('folderPath').value.trim();
  const copy = document.getElementById('copyMode').checked;
  const out = document.getElementById('organizeResult');
  if(!folder){ out.innerText = '⚠️ Enter folder path (server path).'; return; }
  out.innerText = '⏳ Organizing...';
  try{
    const res = await fetch('/api/organize', {
      method: 'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({folder, copy})
    });
    const data = await res.json();
    if(data.status === 'success'){
      out.innerHTML = `✅ ${data.moved_count} files processed.`;
      if(data.errors && data.errors.length){
        out.innerHTML += `<br><strong>Errors:</strong><br>` + data.errors.map(e=>`${e.file}: ${e.error}`).join('<br>');
      }
    } else {
      out.innerText = `❌ ${data.message || 'Error'}`;
    }
  } catch(err){
    out.innerText = `❌ Request failed: ${err.message}`;
  }
});
