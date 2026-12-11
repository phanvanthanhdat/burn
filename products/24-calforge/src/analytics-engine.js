export function computeWorkspaceAnalytics(state, workspaceId = null) {
  const hosts = workspaceId
    ? state.hosts.filter((h) => h.workspaceId === workspaceId)
    : state.hosts;
  const bookings = workspaceId
    ? state.bookings.filter((b) => b.workspaceId === workspaceId)
    : state.bookings;
  const eventTypes = workspaceId
    ? state.eventTypes.filter((e) => e.workspaceId === workspaceId)
    : state.eventTypes;
  const routingSubs = workspaceId
    ? state.routingSubmissions.filter((r) => r.workspaceId === workspaceId)
    : state.routingSubmissions;

  let confirmed = 0;
  let pending = 0;
  let cancelled = 0;
  let declined = 0;
  let completed = 0;
  let noShow = 0;
  let totalBookedMinutes = 0;
  let totalLeadTimeMinutes = 0;
  let leadTimeSamples = 0;
  let grossRevenueCents = 0;
  let paidRevenueCents = 0;

  for (const b of bookings) {
    if (b.status === 'confirmed') confirmed++;
    else if (b.status === 'pending') pending++;
    else if (b.status === 'cancelled') cancelled++;
    else if (b.status === 'declined') declined++;

    if (b.attendanceStatus === 'completed') completed++;
    if (b.attendanceStatus === 'no_show') noShow++;

    if (b.status !== 'cancelled' && b.status !== 'declined') {
      const mins = Math.max(0, Math.round((Date.parse(b.endAt) - Date.parse(b.startAt)) / 60000));
      totalBookedMinutes += mins;
      const leadMins = Math.round((Date.parse(b.startAt) - Date.parse(b.createdAt)) / 60000);
      if (Number.isFinite(leadMins) && leadMins >= 0) {
        totalLeadTimeMinutes += leadMins;
        leadTimeSamples++;
      }
      const price = Number(b.priceCents || 0);
      grossRevenueCents += price;
      if (b.paymentStatus === 'paid') paidRevenueCents += price;
    }
  }

  const activeTotal = confirmed + pending;
  const attendanceDecided = completed + noShow;
  const noShowRatePct = attendanceDecided > 0 ? Number(((noShow / attendanceDecided) * 100).toFixed(1)) : 0;
  const cancellationRatePct = bookings.length > 0 ? Number(((cancelled / bookings.length) * 100).toFixed(1)) : 0;
  const avgLeadTimeHours = leadTimeSamples > 0
    ? Number((totalLeadTimeMinutes / leadTimeSamples / 60).toFixed(1))
    : 0;

  const totalWeight = hosts.reduce((acc, h) => acc + Math.max(0.1, Number(h.weight || 1)), 0) || 1;
  const hostMetrics = hosts.map((h) => {
    const hostBookings = bookings.filter((b) => {
      const ids = Array.isArray(b.hostIds) ? b.hostIds : [b.hostId];
      return ids.includes(h.id);
    });
    const hostActive = hostBookings.filter((b) => b.status === 'confirmed' || b.status === 'pending');
    const hostCompleted = hostBookings.filter((b) => b.attendanceStatus === 'completed').length;
    const hostNoShow = hostBookings.filter((b) => b.attendanceStatus === 'no_show').length;
    const hostCancelled = hostBookings.filter((b) => b.status === 'cancelled').length;
    const minutesBooked = hostActive.reduce(
      (sum, b) => sum + Math.max(0, Math.round((Date.parse(b.endAt) - Date.parse(b.startAt)) / 60000)),
      0
    );
    const weight = Math.max(0.1, Number(h.weight || 1));
    const targetSharePct = Number(((weight / totalWeight) * 100).toFixed(1));
    const actualSharePct = activeTotal > 0 ? Number(((hostActive.length / activeTotal) * 100).toFixed(1)) : 0;
    const normalizedLoad = Number((hostActive.length / weight).toFixed(2));
    return {
      hostId: h.id,
      name: h.name,
      email: h.email,
      timeZone: h.timeZone,
      weight,
      totalBookings: hostBookings.length,
      activeBookings: hostActive.length,
      completed: hostCompleted,
      noShow: hostNoShow,
      cancelled: hostCancelled,
      minutesBooked,
      targetSharePct,
      actualSharePct,
      normalizedLoad
    };
  });

  // Jain's fairness index on weight-normalized loads: (sum x)^2 / (n * sum x^2)
  let fairnessIndex = 1;
  if (hostMetrics.length > 1) {
    const loads = hostMetrics.map((m) => m.normalizedLoad);
    const sum = loads.reduce((a, b) => a + b, 0);
    const sumSq = loads.reduce((a, b) => a + b * b, 0);
    if (sumSq > 0) {
      fairnessIndex = Number(((sum * sum) / (loads.length * sumSq)).toFixed(3));
    }
  }

  const eventTypeBreakdown = eventTypes.map((et) => {
    const etBookings = bookings.filter((b) => b.eventTypeId === et.id);
    const etActive = etBookings.filter((b) => b.status === 'confirmed' || b.status === 'pending').length;
    return {
      eventTypeId: et.id,
      slug: et.slug,
      title: et.title,
      assignmentMode: et.assignmentMode,
      durationMinutes: et.durationMinutes,
      totalBookings: etBookings.length,
      activeBookings: etActive,
      revenueCents: etBookings
        .filter((b) => b.status !== 'cancelled' && b.status !== 'declined')
        .reduce((s, b) => s + Number(b.priceCents || 0), 0)
    };
  });

  const qualifiedLeads = routingSubs.filter((r) => r.outcome?.qualified).length;
  const disqualifiedLeads = routingSubs.length - qualifiedLeads;
  const routingBookings = bookings.filter((b) => Boolean(b.routingSubmissionId)).length;

  return {
    summary: {
      totalBookings: bookings.length,
      confirmed,
      pending,
      cancelled,
      declined,
      completed,
      noShow,
      activeBookings: activeTotal,
      totalBookedMinutes,
      noShowRatePct,
      cancellationRatePct,
      avgLeadTimeHours,
      grossRevenueCents,
      paidRevenueCents,
      roundRobinFairnessIndex: fairnessIndex,
      activeHolds: (state.slotHolds || []).filter(
        (h) => (!workspaceId || h.workspaceId === workspaceId) && Date.parse(h.expiresAt) > Date.now()
      ).length
    },
    funnel: {
      routingSubmissions: routingSubs.length,
      qualifiedLeads,
      disqualifiedLeads,
      qualificationRatePct: routingSubs.length > 0 ? Number(((qualifiedLeads / routingSubs.length) * 100).toFixed(1)) : 0,
      routedBookings: routingBookings,
      leadToBookingRatePct: qualifiedLeads > 0 ? Number(((routingBookings / qualifiedLeads) * 100).toFixed(1)) : 0
    },
    hosts: hostMetrics,
    eventTypes: eventTypeBreakdown
  };
}

export function findDueReminders(state, nowMs = Date.now()) {
  const due = [];
  for (const b of state.bookings) {
    if (b.status !== 'confirmed') continue;
    const startMs = Date.parse(b.startAt);
    if (!Number.isFinite(startMs) || startMs <= nowMs) continue;
    const et = state.eventTypes.find((e) => e.id === b.eventTypeId);
    const offsets = Array.isArray(et?.reminderMinutesBefore) && et.reminderMinutesBefore.length > 0
      ? et.reminderMinutesBefore
      : [1440, 60];
    const sent = new Set(b.remindersSent || []);
    const minsUntil = (startMs - nowMs) / 60000;
    for (const offsetMin of offsets) {
      const key = `${offsetMin}m`;
      if (!sent.has(key) && minsUntil <= offsetMin && minsUntil > 0) {
        due.push({ booking: b, offsetMinutes: offsetMin, reminderKey: key });
      }
    }
  }
  return due;
}
