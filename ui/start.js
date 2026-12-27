const button=document.querySelector("button"),address=document.querySelector(".addr code");
button.hidden=false;
button.addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText(address.textContent);button.textContent="Copied";setTimeout(()=>{button.textContent="Copy"},1600)}
  catch{getSelection().selectAllChildren(address)}
});
