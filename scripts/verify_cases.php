<?php
define('IS_INDEX', true);
define('URL_BLIND', 'home');
// 将本文件放到 PbootCMS 站点根目录后执行：
//   /opt/php74/bin/php verify_cases.php
require __DIR__ . '/core/init.php';

$pp = new \app\home\controller\ParserController();
$cases = array(
  'CTRL'  => '{pboot:if(1==1)}YES{/pboot:if}',
  'SUPER' => '{pboot:if($_GET[a])}YES{/pboot:if}',
  'BRACE' => '{pboot:if(strlen("}")>0)}YES{/pboot:if}',
);
foreach ($cases as $k => $c) {
    $o = $pp->parserIfLabel($c);
    echo $k, ' => ', str_replace(array("\r","\n"), ' ', $o), "\n";
}
echo 'PHPVER=', PHP_VERSION, "\n";
