<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Resend, Postmark, AWS, and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

    'ai' => [
        'enabled' => filter_var(env('AI_SUMMARY_ENABLED', true), FILTER_VALIDATE_BOOLEAN),
        'api_url' => env('AI_API_URL', 'https://api.openai.com/v1/chat/completions'),
        'api_key' => env('AI_API_KEY'),
        'model' => env('AI_MODEL', 'gpt-4o-mini'),
        'timeout' => (int) env('AI_TIMEOUT_SECONDS', 25),
    ],

    'ad' => [
        'enabled' => filter_var(env('AD_ENABLED', false), FILTER_VALIDATE_BOOLEAN),
        'host' => env('AD_HOST', '10.62.38.216'),
        'port' => (int) env('AD_PORT', 636),
        'use_tls' => filter_var(env('AD_USE_TLS', true), FILTER_VALIDATE_BOOLEAN),
        'realm' => env('AD_REALM', 'CORP.LOCAL'),
        'netbios' => env('AD_NETBIOS', 'CORP'),
        'base_dn' => env('AD_BASE_DN', 'DC=corp,DC=local'),
        'bind_dn' => env('AD_BIND_DN', 'CN=Administrator,CN=Users,DC=corp,DC=local'),
        'bind_password' => env('AD_BIND_PASSWORD', ''),
        'enroll_token' => env('AD_ENROLL_TOKEN', 'sp_enroll_corp_2026'),
    ],

];
