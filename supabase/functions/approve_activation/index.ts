import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (request) => {
  try {
    const authHeader = request.headers.get("Authorization");
    if (!authHeader) return new Response("Missing authorization", { status: 401 });

    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const publishableKey = Deno.env.get("SUPABASE_PUBLISHABLE_KEY")!;
    const secretKey = Deno.env.get("SUPABASE_SECRET_KEY")!;

    const caller = createClient(supabaseUrl, publishableKey, {
      global: { headers: { Authorization: authHeader } },
    });
    const { data: callerData, error: callerError } = await caller.auth.getUser();
    if (callerError || !callerData.user) {
      return new Response("Invalid session", { status: 401 });
    }

    const admin = createClient(supabaseUrl, secretKey);
    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("is_admin")
      .eq("id", callerData.user.id)
      .single();
    if (profileError || !profile?.is_admin) {
      return new Response("Administrator access required", { status: 403 });
    }

    const body = await request.json();
    const requestId = String(body.request_id || "");
    if (!requestId) return new Response("request_id is required", { status: 400 });

    const { data: activation, error: activationError } = await admin
      .from("activation_requests")
      .select("id,user_id,device_id,status")
      .eq("id", requestId)
      .single();
    if (activationError || !activation) {
      return new Response("Activation request not found", { status: 404 });
    }

    const { error: entitlementError } = await admin
      .from("entitlements")
      .upsert({
        user_id: activation.user_id,
        device_id: activation.device_id,
        active: true,
      }, { onConflict: "user_id,device_id" });
    if (entitlementError) return new Response(entitlementError.message, { status: 500 });

    const { error: requestError } = await admin
      .from("activation_requests")
      .update({
        status: "approved",
        approved_at: new Date().toISOString(),
        approved_by: callerData.user.id,
      })
      .eq("id", requestId);
    if (requestError) return new Response(requestError.message, { status: 500 });

    return Response.json({ ok: true, request_id: requestId });
  } catch (error) {
    return Response.json({ ok: false, error: String(error) }, { status: 500 });
  }
});
