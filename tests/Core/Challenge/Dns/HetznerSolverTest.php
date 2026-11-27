<?php

/*
 * This file is part of the Acme PHP project.
 *
 * (c) Titouan Galopin <galopintitouan@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\AcmePhp\Core\Challenge\Dns;

use AcmePhp\Core\Challenge\Dns\DnsDataExtractor;
use AcmePhp\Core\Challenge\Dns\HetznerSolver;
use AcmePhp\Core\Exception\Protocol\ChallengeFailedException;
use AcmePhp\Core\Protocol\AuthorizationChallenge;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Prophecy\PhpUnit\ProphecyTrait;

class HetznerSolverTest extends TestCase
{
    use ProphecyTrait;

    private const array HEADERS = ['Authorization' => 'Bearer stub'];

    public function testSupports(): void
    {
        $mockExtractor = $this->prophesize(DnsDataExtractor::class);
        $mockClient = $this->prophesize(ClientInterface::class);
        $stubChallenge = $this->prophesize(AuthorizationChallenge::class);

        $solver = new HetznerSolver($mockExtractor->reveal(), $mockClient->reveal());

        $stubChallenge->getType()->willReturn('dns-01');
        $this->assertTrue($solver->supports($stubChallenge->reveal()));

        $stubChallenge->getType()->willReturn('http-01');
        $this->assertFalse($solver->supports($stubChallenge->reveal()));
    }

    public function testSolveUsesParentZone(): void
    {
        $stubChallenge = $this->createChallenge('kalender.unterwurmbach.de', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/kalender.unterwurmbach.de', $this->options())
            ->willReturn($this->error(404, 'not_found'))
            ->shouldBeCalledOnce();
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/unterwurmbach.de', $this->options())
            ->willReturn($this->zone('unterwurmbach.de'))
            ->shouldBeCalledOnce();
        $mockClient->request(
            'POST',
            'https://api.hetzner.cloud/v1/zones/unterwurmbach.de/rrsets/_acme-challenge.kalender/TXT/actions/add_records',
            $this->options(['records' => [['value' => '"record_value"']]])
        )->willReturn($this->action('success'))->shouldBeCalledOnce();

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);
        $solver->solve($stubChallenge);
    }

    public function testSolveAllGroupsRecordsAndUsesApex(): void
    {
        $challenge = $this->createChallenge('example.com', 'value1');
        $wildcardChallenge = $this->createChallenge('example.com', 'value2');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->willReturn($this->zone('example.com'))
            ->shouldBeCalledOnce();
        $mockClient->request(
            'POST',
            'https://api.hetzner.cloud/v1/zones/example.com/rrsets/_acme-challenge/TXT/actions/add_records',
            $this->options(['records' => [['value' => '"value1"'], ['value' => '"value2"']]])
        )->willReturn($this->action('success'))->shouldBeCalledOnce();

        $solver = new HetznerSolver($this->createExtractor([$challenge, $wildcardChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);
        $solver->solveAll([$challenge, $wildcardChallenge]);
    }

    public function testSolveWaitsForRunningAction(): void
    {
        $stubChallenge = $this->createChallenge('example.com', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->willReturn($this->zone('example.com'));
        $mockClient->request('POST', 'https://api.hetzner.cloud/v1/zones/example.com/rrsets/_acme-challenge/TXT/actions/add_records', $this->options(['records' => [['value' => '"record_value"']]]))
            ->willReturn($this->action('running'));
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/actions/42', $this->options())
            ->willReturn($this->action('running'), $this->action('success'))
            ->shouldBeCalledTimes(2);

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal(), actionPollInterval: 0);
        $solver->configure(['api_token' => 'stub']);
        $solver->solve($stubChallenge);
    }

    public function testSolveFailsOnFailedAction(): void
    {
        $stubChallenge = $this->createChallenge('example.com', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->willReturn($this->zone('example.com'));
        $mockClient->request('POST', 'https://api.hetzner.cloud/v1/zones/example.com/rrsets/_acme-challenge/TXT/actions/add_records', $this->options(['records' => [['value' => '"record_value"']]]))
            ->willReturn($this->action('error'));

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);

        $this->expectException(ChallengeFailedException::class);
        $this->expectExceptionMessage('The Hetzner action 42 failed: action failed');
        $solver->solve($stubChallenge);
    }

    public function testSolveFailsWhenZoneNotFound(): void
    {
        $stubChallenge = $this->createChallenge('sub.example.com', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/sub.example.com', $this->options())
            ->willReturn($this->error(404, 'not_found'));
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->willReturn($this->error(404, 'not_found'));
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/com', $this->options())
            ->shouldNotBeCalled();

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);

        $this->expectException(ChallengeFailedException::class);
        $this->expectExceptionMessage('Unable to find a Hetzner zone for the domain "sub.example.com"');
        $solver->solve($stubChallenge);
    }

    public function testSolveFailsOnUnauthorizedToken(): void
    {
        $stubChallenge = $this->createChallenge('sub.example.com', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/sub.example.com', $this->options())
            ->willReturn($this->error(401, 'unauthorized'));
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->shouldNotBeCalled();

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);

        $this->expectException(ChallengeFailedException::class);
        $this->expectExceptionMessage('HTTP 401, unauthorized');
        $solver->solve($stubChallenge);
    }

    public function testCleanup(): void
    {
        $stubChallenge = $this->createChallenge('kalender.unterwurmbach.de', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/kalender.unterwurmbach.de', $this->options())
            ->willReturn($this->error(404, 'not_found'));
        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/unterwurmbach.de', $this->options())
            ->willReturn($this->zone('unterwurmbach.de'));
        $mockClient->request(
            'POST',
            'https://api.hetzner.cloud/v1/zones/unterwurmbach.de/rrsets/_acme-challenge.kalender/TXT/actions/remove_records',
            $this->options(['records' => [['value' => '"record_value"']]])
        )->willReturn($this->action('success'))->shouldBeCalledOnce();

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);
        $solver->cleanup($stubChallenge);
    }

    public function testCleanupIgnoresMissingRecords(): void
    {
        $stubChallenge = $this->createChallenge('example.com', 'record_value');
        $mockClient = $this->prophesize(ClientInterface::class);

        $mockClient->request('GET', 'https://api.hetzner.cloud/v1/zones/example.com', $this->options())
            ->willReturn($this->zone('example.com'));
        $mockClient->request('POST', 'https://api.hetzner.cloud/v1/zones/example.com/rrsets/_acme-challenge/TXT/actions/remove_records', $this->options(['records' => [['value' => '"record_value"']]]))
            ->willReturn($this->error(404, 'not_found'))
            ->shouldBeCalledOnce();

        $solver = new HetznerSolver($this->createExtractor([$stubChallenge]), $mockClient->reveal());
        $solver->configure(['api_token' => 'stub']);
        $solver->cleanup($stubChallenge);
    }

    private function createChallenge(string $domain, string $recordValue): AuthorizationChallenge
    {
        return new AuthorizationChallenge($domain, 'pending', 'dns-01', 'http://example.com/challenge', 'token', $recordValue);
    }

    /**
     * @param AuthorizationChallenge[] $challenges
     */
    private function createExtractor(array $challenges): DnsDataExtractor
    {
        $mockExtractor = $this->prophesize(DnsDataExtractor::class);
        foreach ($challenges as $challenge) {
            $mockExtractor->getRecordName($challenge)->willReturn('_acme-challenge.'.$challenge->getDomain().'.');
            $mockExtractor->getRecordValue($challenge)->willReturn($challenge->getPayload());
        }

        return $mockExtractor->reveal();
    }

    private function options(?array $json = null): array
    {
        $options = ['headers' => self::HEADERS, 'http_errors' => false];
        if (null !== $json) {
            $options['json'] = $json;
        }

        return $options;
    }

    private function zone(string $name): Response
    {
        return new Response(200, [], json_encode(['zone' => ['id' => 1, 'name' => $name]]));
    }

    private function action(string $status): Response
    {
        return new Response(201, [], json_encode(['action' => [
            'id' => 42,
            'status' => $status,
            'error' => 'error' === $status ? ['code' => 'action_failed', 'message' => 'action failed'] : null,
        ]]));
    }

    private function error(int $statusCode, string $code): Response
    {
        return new Response($statusCode, [], json_encode(['error' => ['code' => $code, 'message' => $code]]));
    }
}
