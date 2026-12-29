const master=document.querySelector('#select-page');
if(master){
  const all=master.querySelector('input'),boxes=[...document.querySelectorAll('input[name=ids]')],button=document.querySelector('button[value=selected]');
  const sync=()=>{const n=boxes.filter(b=>b.checked).length;all.checked=boxes.length>0&&n===boxes.length;all.indeterminate=n>0&&n<boxes.length;button.disabled=!n;button.textContent=`Descargar seleccionados (${n})`};
  all.onchange=()=>{boxes.forEach(b=>b.checked=all.checked);sync()};
  boxes.forEach(b=>b.onchange=sync);
  master.hidden=!boxes.length;window.addEventListener('pageshow',sync);sync();
}
