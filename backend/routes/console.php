<?php

use Illuminate\Support\Facades\Schedule;

Schedule::command('sentinelpulse:check-heartbeats')->everyMinute()->withoutOverlapping();
Schedule::command('sentinelpulse:probe-network')->everyMinute()->withoutOverlapping();
Schedule::command('sentinelpulse:prune-metrics')->dailyAt('02:00')->withoutOverlapping();
