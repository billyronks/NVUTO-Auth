"use strict";
let access = "", refresh = "", challenge = "", enrollment = "", refreshInFlight = null;
const fragment = new URLSearchParams(location.hash.slice(1));
history.replaceState(null, "", location.pathname);
const form = document.querySelector("form"), status = document.querySelector("#status");
const value = name => { const el = form.elements.namedItem(name); return el ? el.value : ""; };

async function call(path, body, method = "POST", allowRefresh = true) {
 const result = await fetch("/api/v1/auth/" + path, {
  method,
  credentials: "omit",
  headers: {"Content-Type": "application/json", ...(access ? {Authorization: "Bearer " + access} : {})},
  ...(method === "GET" ? {} : {body: JSON.stringify(body || {})})
 });
 const json = await result.json();
 if (result.status === 401 && allowRefresh && refresh && path !== "refresh" && path !== "login" && path !== "logout") {
  await refreshSession();
  return call(path, body, method, false);
 }
 if (!result.ok) {
  const err = Error(json.error || (result.status === 503 ? "service_unavailable" : "Request failed"));
  err.status = result.status;
  throw err;
 }
 return json.data;
}

async function refreshSession() {
 if (!refresh) throw Error("invalid_credentials");
 if (!refreshInFlight) {
  const tokenToUse = refresh;
  refreshInFlight = call("refresh", {refresh_token: tokenToUse}, "POST", false)
   .then(data => { credentials(data); return data; })
   .catch(err => { if (err.status === 401) clearCredentials(); throw err; })
   .finally(() => { refreshInFlight = null; });
 }
 return refreshInFlight;
}

function credentials(data) { if (data && data.access_token) {access = data.access_token; refresh = data.refresh_token; challenge = "";} }
function button(id, fn) {
 const el = document.querySelector("#" + id);
 if (!el) return;
 el.addEventListener("click", async () => {
  try { const data = await fn(); credentials(data); status.textContent = (data && data.message) || "Done"; }
  catch (e) { status.textContent = e.status === 503 ? "Authentication temporarily unavailable (503). Session preserved." : e.message; }
 });
}
button("login", async()=>{const data = challenge ? await call("mfa/verify", {token:challenge, code:value("code"),recovery_code:value("recovery_code")}, "POST", false) : await call("login", {tenant:value("tenant"),email:value("email"),password:value("password")}, "POST", false); if(data.mfa_required){challenge=data.challenge;return {message:"Enter your authenticator code and select Sign in again."};} form.elements.namedItem("password").value="";if(data.mfa_enrollment_required)data.message="MFA re-enrollment is required. Enter your password and select Set up MFA.";return data;});
button("register",()=>call("register",{tenant:value("tenant"),email:value("email"),password:value("password"),...(value("name")?{name:value("name")}:{})},"POST",false));
button("forgot",()=>call("forgot-password",{tenant:value("tenant"),email:value("email")},"POST",false));
button("verify-resend",()=>call("resend-verification",{tenant:value("tenant"),email:value("email")},"POST",false));
button("complete",async()=>{const action=fragment.get("action");const path={verify:"verify-email",reset:"reset-password",invite:"invitations/accept"}[action];if(!path)throw Error("Open the link from your account email first.");const data=await call(path,{token:fragment.get("token"),...(action==="verify"?{}:{new_password:value("new_password")})},"POST",false);fragment.delete("token");form.elements.namedItem("password").value="";return data;});
button("me",async()=>{const data=await call("me",null,"GET",true);document.querySelector("#identity").textContent=JSON.stringify(data,null,2);return data;});
button("logout",async()=>{try{return await call("logout",{refresh_token:refresh},"POST",false);}finally{clearCredentials();document.querySelector("#identity").textContent="";document.querySelector("#security").textContent="";}});

const security = document.querySelector("#security");
async function proof() {return (await call("step-up",{password:value("password"),code:value("code"),recovery_code:value("recovery_code")})).proof;}
function clearCredentials() {access="";refresh="";challenge="";enrollment="";refreshInFlight=null;form.elements.namedItem("password").value="";form.elements.namedItem("new_password").value="";form.elements.namedItem("recovery_code").value="";}
button("setup",async()=>{const data=await call("mfa/setup",{proof:await proof()});enrollment=data.enrollment_token;security.textContent="Add this secret to your authenticator: "+data.secret+"\nThen enter its code and select Confirm MFA setup. This setup expires in ten minutes.";return {message:"Pending setup created. Your active factor is preserved."};});
button("confirm",async()=>{if(!enrollment)throw Error("Start MFA setup in this tab first.");const data=await call("mfa/confirm",{token:enrollment,code:value("code")});clearCredentials();security.textContent="Save these recovery codes once:\n"+data.recovery_codes.join("\n");return data;});
button("disable",async()=>{const data=await call("mfa/disable",{proof:await proof()});clearCredentials();security.textContent="";return data;});
button("change",async()=>{const data=await call("change-password",{proof:await proof(),new_password:value("new_password")});clearCredentials();return data;});
button("sessions",async()=>{const data=await call("sessions",null,"GET");security.textContent=JSON.stringify(data,null,2);return {message:"Your active sessions."};});
button("others",()=>call("sessions/revoke-others"));
button("revoke",()=>call("sessions/"+encodeURIComponent(value("session_id")),{},"DELETE"));
button("invite",async()=>{const data=await call("invitations",{email:value("invite_email"),...(value("invite_name")?{name:value("invite_name")}:{}),proof:await proof()});form.elements.namedItem("invite_id").value=data.user_id;return {message:"Invitation queued for email delivery."};});
button("resend",async()=>call("invitations/"+encodeURIComponent(value("invite_id"))+"/resend",{proof:await proof()}));
button("cancel",async()=>call("invitations/"+encodeURIComponent(value("invite_id")),{proof:await proof()},"DELETE"));
button("admin-mfa-reset",async()=>call("admin/mfa-reset",{user_id:value("target_user_id"),proof:await proof()}));
button("admin-disable",async()=>call("admin/user-state",{user_id:value("target_user_id"),state:"disabled",proof:await proof()}));
button("admin-enable",async()=>call("admin/user-state",{user_id:value("target_user_id"),state:"active",proof:await proof()}));
button("clear",()=>{security.textContent="";return {message:"Displayed secrets cleared."};});
