<?php

/*
 * This file is part of the Acme PHP project.
 *
 * (c) Titouan Galopin <galopintitouan@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace AcmePhp\Core\Challenge\Dns;

use AcmePhp\Core\Challenge\ConfigurableServiceInterface;
use AcmePhp\Core\Challenge\MultipleChallengesSolverInterface;
use AcmePhp\Core\Exception\Protocol\ChallengeFailedException;
use AcmePhp\Core\Protocol\AuthorizationChallenge;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerAwareTrait;
use Psr\Log\NullLogger;
use Webmozart\Assert\Assert;

/**
 * ACME DNS solver with automate configuration of a Hetzner DNS zone (Hetzner Cloud API).
 *
 * @see https://docs.hetzner.cloud/reference/cloud#tag/zone-rrset-actions
 */
class HetznerSolver implements MultipleChallengesSolverInterface, ConfigurableServiceInterface
{
    use LoggerAwareTrait;

    private const API_URL = 'https://api.hetzner.cloud/v1';

    /**
     * @var DnsDataExtractor
     */
    private $extractor;

    /**
     * @var ClientInterface
     */
    private $client;

    /**
     * @var float
     */
    private $actionPollInterval;

    /**
     * @var int
     */
    private $actionTimeout;

    /**
     * @var string|null
     */
    private $apiToken;

    /**
     * @var array<string, string>
     */
    private $cacheZones = [];

    public function __construct(?DnsDataExtractor $extractor = null, ?ClientInterface $client = null, float $actionPollInterval = 1.0, int $actionTimeout = 60)
    {
        $this->extractor = $extractor ?: new DnsDataExtractor();
        $this->client = $client ?: new Client();
        $this->actionPollInterval = $actionPollInterval;
        $this->actionTimeout = $actionTimeout;
        $this->logger = new NullLogger();
    }

    /**
     * Configure the service with a set of configuration.
     */
    public function configure(array $config)
    {
        Assert::keyExists($config, 'api_token', 'The Hetzner solver requires the "api_token" option.');
        Assert::stringNotEmpty($config['api_token'], 'The Hetzner solver option "api_token" must be a non-empty string.');

        if ($config['api_token'] !== $this->apiToken) {
            // A different token gives access to a different project, hence different zones
            $this->cacheZones = [];
        }

        $this->apiToken = $config['api_token'];
    }

    public function supports(AuthorizationChallenge $authorizationChallenge): bool
    {
        return 'dns-01' === $authorizationChallenge->getType();
    }

    public function solve(AuthorizationChallenge $authorizationChallenge)
    {
        $this->solveAll([$authorizationChallenge]);
    }

    public function solveAll(array $authorizationChallenges)
    {
        foreach ($this->groupRecordsPerZone($authorizationChallenges) as $zone => $records) {
            foreach ($records as $rrName => $values) {
                $this->logger->debug('Adding TXT records', ['zone' => $zone, 'name' => $rrName]);

                $response = $this->request('POST', $this->getRRSetActionUrl($zone, $rrName, 'add_records'), [
                    'records' => $this->formatRecords($values),
                ]);
                $this->assertSuccessfulResponse($response, sprintf('add TXT records "%s" to zone "%s"', $rrName, $zone));
                $this->waitForAction($response);
            }
        }
    }

    public function cleanup(AuthorizationChallenge $authorizationChallenge)
    {
        $this->cleanupAll([$authorizationChallenge]);
    }

    public function cleanupAll(array $authorizationChallenges)
    {
        foreach ($this->groupRecordsPerZone($authorizationChallenges) as $zone => $records) {
            foreach ($records as $rrName => $values) {
                $this->logger->debug('Removing TXT records', ['zone' => $zone, 'name' => $rrName]);

                $response = $this->request('POST', $this->getRRSetActionUrl($zone, $rrName, 'remove_records'), [
                    'records' => $this->formatRecords($values),
                ]);
                if (404 === $response->getStatusCode()) {
                    $this->logger->info('TXT records already removed', ['zone' => $zone, 'name' => $rrName]);
                    continue;
                }
                $this->assertSuccessfulResponse($response, sprintf('remove TXT records "%s" from zone "%s"', $rrName, $zone));
                $this->waitForAction($response);
            }
        }
    }

    /**
     * @param AuthorizationChallenge[] $authorizationChallenges
     *
     * @return array<string, array<string, string[]>> record values indexed by zone name and record name relative to the zone
     */
    private function groupRecordsPerZone(array $authorizationChallenges): array
    {
        Assert::allIsInstanceOf($authorizationChallenges, AuthorizationChallenge::class);

        $records = [];
        foreach ($authorizationChallenges as $authorizationChallenge) {
            $zone = $this->getZone($authorizationChallenge->getDomain());
            $recordName = rtrim($this->extractor->getRecordName($authorizationChallenge), '.');
            $rrName = substr($recordName, 0, -\strlen('.'.$zone));
            $value = $this->extractor->getRecordValue($authorizationChallenge);

            if (!\in_array($value, $records[$zone][$rrName] ?? [], true)) {
                $records[$zone][$rrName][] = $value;
            }
        }

        return $records;
    }

    /**
     * Finds the Hetzner zone hosting the given domain by checking the longest candidate first
     * (e.g. "kalender.unterwurmbach.de", then "unterwurmbach.de").
     */
    private function getZone(string $domain): string
    {
        $domain = strtolower(rtrim($domain, '.'));
        if (isset($this->cacheZones[$domain])) {
            return $this->cacheZones[$domain];
        }

        $labels = explode('.', $domain);
        while (\count($labels) >= 2) {
            $candidate = implode('.', $labels);
            $response = $this->request('GET', self::API_URL.'/zones/'.rawurlencode($candidate));

            if (200 === $response->getStatusCode()) {
                $data = json_decode((string) $response->getBody(), true);

                return $this->cacheZones[$domain] = $data['zone']['name'] ?? $candidate;
            }
            if (404 !== $response->getStatusCode()) {
                $this->assertSuccessfulResponse($response, sprintf('fetch zone "%s"', $candidate));
            }

            array_shift($labels);
        }

        throw new ChallengeFailedException(sprintf('Unable to find a Hetzner zone for the domain "%s". Check that the zone exists in the project of the configured API token.', $domain));
    }

    private function getRRSetActionUrl(string $zone, string $rrName, string $action): string
    {
        return sprintf('%s/zones/%s/rrsets/%s/TXT/actions/%s', self::API_URL, rawurlencode($zone), rawurlencode($rrName), $action);
    }

    /**
     * @param string[] $values
     */
    private function formatRecords(array $values): array
    {
        return array_map(function (string $value) {
            // The API rejects TXT values not enclosed in double quotes
            return ['value' => '"'.$value.'"'];
        }, $values);
    }

    /**
     * Waits until the asynchronous action returned by the API has finished.
     */
    private function waitForAction(ResponseInterface $response): void
    {
        $action = json_decode((string) $response->getBody(), true)['action'] ?? null;
        if (!\is_array($action) || !isset($action['id'])) {
            return;
        }

        $deadline = microtime(true) + $this->actionTimeout;
        while ('running' === ($action['status'] ?? null)) {
            if (microtime(true) >= $deadline) {
                throw new ChallengeFailedException(sprintf('Timeout while waiting for the Hetzner action %d to finish.', $action['id']));
            }

            usleep((int) ($this->actionPollInterval * 1000000));

            $actionResponse = $this->request('GET', self::API_URL.'/zones/actions/'.$action['id']);
            $this->assertSuccessfulResponse($actionResponse, sprintf('fetch action %d', $action['id']));
            $action = json_decode((string) $actionResponse->getBody(), true)['action'] ?? [];
        }

        if ('success' !== ($action['status'] ?? null)) {
            throw new ChallengeFailedException(sprintf('The Hetzner action %d failed: %s', $action['id'] ?? 0, $action['error']['message'] ?? 'unknown error'));
        }
    }

    private function request(string $method, string $url, ?array $json = null): ResponseInterface
    {
        Assert::notNull($this->apiToken, 'The Hetzner solver is not configured, the "api_token" option is missing.');

        $options = [
            'headers' => [
                'Authorization' => 'Bearer '.$this->apiToken,
            ],
            'http_errors' => false,
        ];
        if (null !== $json) {
            $options['json'] = $json;
        }

        return $this->client->request($method, $url, $options);
    }

    private function assertSuccessfulResponse(ResponseInterface $response, string $operation): void
    {
        $statusCode = $response->getStatusCode();
        if ($statusCode >= 200 && $statusCode < 300) {
            return;
        }

        $error = json_decode((string) $response->getBody(), true)['error'] ?? [];

        throw new ChallengeFailedException(sprintf('Unable to %s with the Hetzner API (HTTP %d, %s): %s', $operation, $statusCode, $error['code'] ?? 'unknown', $error['message'] ?? (string) $response->getBody()));
    }
}
