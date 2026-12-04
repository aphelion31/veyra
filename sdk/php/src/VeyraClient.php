<?php

declare(strict_types=1);

namespace Aphelion31\Veyra;

use RuntimeException;

final class VeyraClient
{
    private readonly string $baseUrl;

    public function __construct(
        string $baseUrl = 'http://127.0.0.1:8080',
        private readonly ?string $apiKey = null,
        private readonly int $timeoutSeconds = 3,
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    /** @return array<string, mixed> */
    public function lookup(string $ip = ''): array
    {
        $clean = trim($ip);
        $path = $clean === '' ? '/api/lookup/' : '/api/lookup/'.rawurlencode($clean);

        return $this->requestJson('GET', $path);
    }

    public function field(string $ip, string $field): string
    {
        return $this->request('GET', '/api/lookup/'.rawurlencode(trim($ip)).'/'.rawurlencode(trim($field)));
    }

    /**
     * @param  array<int, string>  $ips
     * @return array<string, array<string, mixed>>
     */
    public function bulk(array $ips): array
    {
        return $this->requestJson('POST', '/api/lookup', json_encode(array_values($ips), JSON_THROW_ON_ERROR));
    }

    /** @return array<string, mixed> */
    public function citGeoIp(string $ip): array
    {
        return $this->requestJson('GET', '/'.rawurlencode(trim($ip)));
    }

    /** @return array<string, mixed> */
    private function requestJson(string $method, string $path, ?string $body = null): array
    {
        $raw = $this->request($method, $path, $body);
        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($decoded)) {
            throw new RuntimeException("Unexpected non-object JSON from Veyra {$path}");
        }

        return $decoded;
    }

    private function request(string $method, string $path, ?string $body = null): string
    {
        $ch = curl_init($this->baseUrl.$path);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize curl handle');
        }

        $headers = ['Accept: application/json'];
        if ($this->apiKey !== null && trim($this->apiKey) !== '') {
            $headers[] = 'X-API-Key: '.trim($this->apiKey);
        }
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
        }

        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => $body,
        ]);

        $response = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        if (! is_string($response)) {
            throw new RuntimeException("Veyra request failed: {$error}");
        }
        if ($status < 200 || $status >= 300) {
            throw new RuntimeException("Veyra {$path} returned HTTP {$status}");
        }

        return $response;
    }
}
