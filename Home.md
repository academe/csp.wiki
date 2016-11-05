Welcome to the csp wiki!

~~~php
<?php

error_reporting(E_ALL);
ini_set('display_errors', '1');

require 'vendor/autoload.php';

$parse = new Academe\Csp\Parse();

$phpmyadmin_latest = "default-src * 'self' http://cspbuilder.info/report/1531252042921098164%3B%2C/ 'nonce-c2Rjc2RjZHNj' 'sha512-c2Rjc2RjZHNj' 'unknown' https://www.google.com  , options inline-script eval-script ; img-src *.tile.openstreetmap.org *.tile.opencyclemap.org https://www.google.com;";
$phpmyadmin_webkit = "default-src 'nonce-c2Rjc2RjZHNj' 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' 'sha256-c2Rjc2RjZHNj'; style-src 'self' 'unsafe-inline'";
$phpmyadmin_policy = "reflected-xss allow; img-src * 'self' 'nonce-c2Rjc2RjZHNj' 'sha512-c2Rjc2RjZHNj'  ; options inline-script eval-script; frame-ancestors 'self'; img-src 'self' data:";

$block_all = "default-src 'none' ;  script-src  'none'; style-src 'none'; img-src 'none'; connect-src 'none'; font-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none';  sandbox;   report-uri    http://cspbuilder.info/report/1531252042921098164%3B%2C/      ";

$playground = "default-src 'self' ; img-src 'self' https://*.google.com data: ; script-src 'self' nonce-nRfqpuKWNuYyUAFPTr6WVNZk9 http://www.google-analytics.com ; style-src 'self' https://fonts.googleapis.com  ; font-src 'self' https://themes.googleusercontent.com ; frame-src 'self' http://example.iana.org ; object-src 'self' https://helpx.adobe.com ; connect-src 'self' https://api.github.com ; ";

//$valid_directives = \Academe\Csp\Directive::validDirectives();
//echo "<pre>Valid Directives = "; var_dump($valid_directives); echo "</pre>";

//$referrer_constants = Academe\Csp\Value\Referrer::validTokens();
//var_dump($referrer_constants);

//$referrer_value = new Academe\Csp\Value\Referrer('never');
//echo " Referrer value = " . $referrer_value->render();
//$xss_value = new Academe\Csp\Value\ReflectedXss('allow');
//echo " XSS value = " . $xss_value->render();

$scheme = new \Academe\Csp\Value\SourceScheme('http-7998+.');
echo "<pre>Scheme = " . $scheme->render() . "</pre>";

$policy = $parse->parsePolicy($phpmyadmin_latest);
$policy->addSource('frame-src', $scheme);
echo "<p style='font-family: monospace'>Policy Render = " . $policy->render() . "</p>";


$hash = new \Academe\Csp\Value\SourceHash('sha256');
//$hash->setAlgo('sha256');
$hash->setValue('sdcsdcdsc');
echo "<pre>Hash = " . $hash->render() . "</pre>";

$kw = new \Academe\Csp\Value\SourceKeyword("KEYWORD_UNSAFE_INLINE");
echo "<pre>A keyword object: " . $kw->render() . "</pre>";

echo "<pre>A keyword static: " . \Academe\Csp\Value\SourceKeyword::KEYWORD_SELF . "</pre>";

//echo "<pre>All valid keywords: "; var_dump(\Academe\Csp\Value\SourceKeyword::validKeywords()); echo "</pre>";

$policy2 = $parse->parsePolicy($block_all);
echo "<pre>block-all: "; echo $policy2->render(); echo "</pre>";
/*
echo "<pre>";
foreach($policy2 as $name => $directive) {echo " $name = " . $directive->render() . '<br />'; var_dump($directive);}
echo "</pre></br />";
*/
//echo "<pre>" . $policy->render() . "</pre>";

//echo "<pre>"; var_dump($parse->parsePolicy($block_all)); echo "</pre></br />";
echo "<pre>"; var_dump($policy /*$parse->parsePolicy($phpmyadmin_latest)*/); echo "</pre><hr />";
echo "<pre>"; var_dump($parse->parsePolicy($playground)); echo "</pre><hr />";
echo "<pre>"; var_dump($parse->parsePolicy($phpmyadmin_webkit)); echo "</pre><hr />";
echo "<pre>"; var_dump($parse->parsePolicy($phpmyadmin_policy)); echo "</pre><hr />";

//var_dump($x);
//$x->test();

~~~