import webpush from "npm:web-push@3.6.7";
import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405, headers: corsHeaders });

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const vapidPublicKey = Deno.env.get("VAPID_PUBLIC_KEY")!;
    const vapidPrivateKey = Deno.env.get("VAPID_PRIVATE_KEY")!;
    const vapidSubject = Deno.env.get("VAPID_SUBJECT") || "mailto:admin@caucasustransfer.ge";

    if (!supabaseUrl || !serviceRoleKey || !vapidPublicKey || !vapidPrivateKey) {
      throw new Error("Push notification secrets are not configured.");
    }

    const body = await req.json();
    const orderId = Number(body.order_id);
    const token = String(body.token || "");
    if (!Number.isSafeInteger(orderId) || orderId <= 0 || !/^[0-9a-f]{64}$/.test(token)) {
      return new Response(JSON.stringify({ error: "Invalid order reference" }), {
        status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const supabase = createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    // Verify possession of the private customer link before dispatching anything.
    const { data: tokenResult, error: tokenError } = await supabase
      .rpc("get_customer_order_by_token", { p_token: token });
    if (tokenError || Number(tokenResult?.order?.id) !== orderId) {
      return new Response(JSON.stringify({ error: "Invalid customer order link" }), {
        status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const { data: order, error: orderError } = await supabase
      .from("orders")
      .select("id,from_location,to_location,travel_date,travel_time,passengers,vehicle,status,assigned_driver_id,created_at")
      .eq("id", orderId)
      .maybeSingle();

    if (orderError) throw orderError;
    if (!order || order.status !== "open" || order.assigned_driver_id !== null) {
      return new Response(JSON.stringify({ skipped: true, reason: "Order is not open" }), {
        status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    const createdAt = new Date(order.created_at).getTime();
    if (!Number.isFinite(createdAt) || Date.now() - createdAt > 5 * 60 * 1000) {
      return new Response(JSON.stringify({ skipped: true, reason: "Order notification window expired" }), {
        status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Insert first: the primary key prevents duplicate notifications for the same order.
    const { error: dispatchError } = await supabase
      .from("driver_order_push_dispatch")
      .insert({ order_id: orderId });
    if (dispatchError?.code === "23505") {
      return new Response(JSON.stringify({ skipped: true, reason: "Already notified" }), {
        status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
    if (dispatchError) throw dispatchError;

    const { data: subscriptions, error: subscriptionsError } = await supabase
      .from("driver_push_subscriptions")
      .select("endpoint,subscription,driver_id");
    if (subscriptionsError) throw subscriptionsError;

    const driverIds = [...new Set((subscriptions || []).map((s: any) => s.driver_id))];
    let approvedIds = new Set<number>();
    if (driverIds.length) {
      const { data: drivers, error: driversError } = await supabase
        .from("drivers")
        .select("id")
        .in("id", driverIds)
        .eq("approved", true)
        .eq("status", "approved");
      if (driversError) throw driversError;
      approvedIds = new Set((drivers || []).map((d: any) => Number(d.id)));
    }

    webpush.setVapidDetails(vapidSubject, vapidPublicKey, vapidPrivateKey);
    const payload = JSON.stringify({
      title: "Новый заказ — Caucasus Transfer",
      body: order.from_location + " → " + order.to_location + " · " + order.travel_date + " · " + order.passengers + " пасс.",
      url: "https://giorgi777gio.github.io/Caucasus-transfer/",
      orderId,
    });

    let delivered = 0;
    const expired: string[] = [];
    await Promise.all((subscriptions || [])
      .filter((s: any) => approvedIds.has(Number(s.driver_id)))
      .map(async (s: any) => {
        try {
          await webpush.sendNotification(s.subscription, payload);
          delivered++;
        } catch (error: any) {
          if (error?.statusCode === 404 || error?.statusCode === 410) expired.push(s.endpoint);
          else console.error("Push delivery failed:", error?.message || error);
        }
      }));

    if (expired.length) {
      await supabase.from("driver_push_subscriptions").delete().in("endpoint", expired);
    }
    await supabase.from("driver_order_push_dispatch")
      .update({ delivered_count: delivered })
      .eq("order_id", orderId);

    return new Response(JSON.stringify({ ok: true, delivered }), {
      status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  } catch (error) {
    console.error("notify-drivers error:", error);
    return new Response(JSON.stringify({ error: error?.message || "Unexpected error" }), {
      status: 500, headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
